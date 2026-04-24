// mise-wings GitHub Action — entry point.
//
// Flow:
//   1. Mint an OIDC JWT from the GHA runner (no secrets in customer repos).
//   2. POST it to the control plane's `/auth` endpoint → session JWT.
//   3. Write ~/.netrc so mise's downloads use HTTP Basic auth against
//      the cache subdomains.
//   4. Export mirror env vars so tool-specific builders (node-build,
//      python-build, etc.) resolve to our cache instead of origin.
//   5. Optionally run `mise install`.
//
// Failure mode priority:
//   - OIDC mint failure → fail loudly. Means GHA permissions misconfigured.
//   - 402 from /auth → fail with subscription-link error. Don't silently
//     fall back to direct-origin downloads; that defeats the whole reason
//     the customer installed mise-wings.
//   - Other 4xx/5xx → fail. Log the response body for debugging.
//   - `mise install` failure (when install=true) → fail. Let the
//     customer see the normal mise error.

const core = require("@actions/core");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");

/**
 * Netrc lines written per cache subdomain. Matches the five hosts
 * classified in `http_util::classify_host` (minus `api.` — that's
 * the control plane and uses Bearer auth, not Basic). `gh-api` is
 * in the list even though it's authenticated upstream via the App
 * install token; we still Basic-auth our own perimeter.
 *
 * Order here doesn't affect behavior — `~/.netrc` is keyed by
 * machine — but we keep it alphabetical so a diff on this file is
 * easy to review.
 */
const CACHE_SUBDOMAINS = ["dl", "gh", "gh-api", "npm"];

/**
 * Env var name → URL-template function. Each template receives the
 * apex host and returns the full mirror URL for that builder. Kept
 * as a flat map so adding a new backend is a one-line change; the
 * per-builder docs tell us exactly which env var they honor.
 *
 * Scope note: intentionally starting with node-build (the most-used
 * mise backend by a wide margin). More backends get added as
 * customers report them missing.
 */
const MIRROR_ENV_VARS = {
  NODE_BUILD_MIRROR_URL: (apex) => `https://dl.${apex}/nodejs.org/dist/`,
};

async function main() {
  // `actions: write` isn't what we need; the OIDC mint requires the
  // workflow to declare `permissions: id-token: write`. If the
  // customer forgot, `getIDToken` throws with a descriptive message —
  // re-throw with context so they know to fix the workflow.
  const apiHost = core.getInput("api_host") || "https://api.mise-wings.en.dev";
  const apexHost = deriveApexHost(core.getInput("apex_host"), apiHost);

  // Audience claim on the OIDC token — must match `EXPECTED_AUDIENCE`
  // on the proxy. The proxy uses the apex (no `api.` prefix) as the
  // audience string — see `terraform/staging-eus2/main.tf` local
  // `expected_audience`. Keeping the derivation in one place means
  // rebranding the apex domain is a single config change.
  const idToken = await mintOidcToken(apexHost);
  core.setSecret(idToken);

  const sessionToken = await exchangeForSession(apiHost, idToken);
  core.setSecret(sessionToken);
  core.setOutput("session_token", sessionToken);

  writeNetrc(apexHost, sessionToken);

  // Mirror env vars — set AFTER netrc so if either step fails, the
  // env doesn't carry stale values into subsequent steps. (core.exportVariable
  // persists the var for the rest of the job, including later steps.)
  for (const [name, template] of Object.entries(MIRROR_ENV_VARS)) {
    core.exportVariable(name, template(apexHost));
  }

  // Also export the session token for other steps that want to call
  // the cache subdomains directly. Not the primary path — netrc
  // handles all automated mise downloads — but useful for debugging.
  core.exportVariable("MISE_WINGS_SESSION_TOKEN", sessionToken);

  const shouldInstall = core.getBooleanInput("install", { required: false });
  if (shouldInstall) {
    runMiseInstall();
  }
}

/**
 * Given an `api_host` like `https://api.mise-wings.en.dev`, extract
 * the apex (`mise-wings.en.dev`). Override-friendly: if the customer
 * explicitly set `apex_host`, use that as-is.
 */
function deriveApexHost(explicit, apiHost) {
  if (explicit) {
    return stripProtocol(explicit);
  }
  const host = stripProtocol(apiHost);
  if (!host.startsWith("api.")) {
    throw new Error(
      `api_host must start with https://api. (got: ${apiHost}); ` +
        `set apex_host explicitly for non-standard layouts.`,
    );
  }
  return host.slice("api.".length);
}

function stripProtocol(url) {
  return url.replace(/^https?:\/\//, "").replace(/\/$/, "");
}

/**
 * Request an OIDC JWT from the GHA runner's token server.
 * `core.getIDToken` fails with "Unable to get ACTIONS_ID_TOKEN_REQUEST_URL"
 * when the workflow hasn't declared `permissions: id-token: write`;
 * wrap that case with a pointer to the docs so the customer knows
 * what to fix.
 */
async function mintOidcToken(audience) {
  try {
    return await core.getIDToken(audience);
  } catch (err) {
    throw new Error(
      `Failed to mint GitHub Actions OIDC token (audience=${audience}). ` +
        `This usually means the calling workflow is missing ` +
        `\`permissions: id-token: write\`. Add it at the job or workflow ` +
        `level and try again. Underlying error: ${err.message}`,
    );
  }
}

/**
 * POST the OIDC token to /auth and parse the session JWT. Error
 * messages are tuned for the most common customer-side failure
 * modes (402 = subscription, 401 = bad token) rather than a generic
 * "HTTP 500" dump.
 */
async function exchangeForSession(apiHost, idToken) {
  const url = `${stripTrailingSlash(apiHost)}/auth`;
  const resp = await fetch(url, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${idToken}`,
      Accept: "application/json",
    },
  });

  const body = await resp.text();

  if (!resp.ok) {
    // Try to pull the structured `detail` out for a more useful
    // message. Falls through to raw body if the response isn't our
    // standard error shape.
    let detail = body;
    try {
      const parsed = JSON.parse(body);
      if (parsed.detail) detail = parsed.detail;
      else if (parsed.error) detail = parsed.error;
    } catch {
      // Non-JSON response — keep the raw text.
    }

    if (resp.status === 402) {
      // Subscription-required 402 already includes a Marketplace link
      // in the detail field (see `proxy/src/routes/auth.rs`).
      throw new Error(`mise-wings subscription required: ${detail}`);
    }
    if (resp.status === 401) {
      throw new Error(
        `mise-wings rejected the OIDC token (401). Check that the ` +
          `workflow runs on a supported event (push, pull_request, etc.) ` +
          `and that the token audience matches the control plane. ` +
          `Detail: ${detail}`,
      );
    }
    throw new Error(
      `POST ${url} returned ${resp.status}: ${detail}`,
    );
  }

  // 2xx: parse the session token out of the body.
  let parsed;
  try {
    parsed = JSON.parse(body);
  } catch (err) {
    throw new Error(
      `Unparseable /auth response body: ${err.message}. First 200 chars: ` +
        body.slice(0, 200),
    );
  }
  if (!parsed.token) {
    throw new Error(
      `/auth response missing \`token\` field. Got: ${JSON.stringify(parsed)}`,
    );
  }
  return parsed.token;
}

function stripTrailingSlash(s) {
  return s.replace(/\/$/, "");
}

/**
 * Write ~/.netrc so mise's plain HTTP downloads authenticate against
 * the cache subdomains. File mode 0600 — curl / wget refuse to read
 * netrc files with looser permissions.
 *
 * If ~/.netrc already exists (rare on ephemeral runners, but possible
 * if the customer's earlier step wrote one), append rather than
 * overwrite. Collisions on our four machines are harmless — netrc
 * uses first-match — but preserving unrelated entries matters if the
 * customer has custom auth for other hosts.
 */
function writeNetrc(apexHost, sessionToken) {
  const lines = CACHE_SUBDOMAINS.map(
    (sub) =>
      `machine ${sub}.${apexHost} login mise-wings password ${sessionToken}`,
  );
  const block = `\n# managed by mise-wings action — do not edit\n${lines.join("\n")}\n`;

  const netrcPath = path.join(os.homedir(), ".netrc");
  const flags = fs.existsSync(netrcPath) ? "a" : "w";
  fs.writeFileSync(netrcPath, block, { flag: flags, mode: 0o600 });
  // Re-chmod defensively — if the file existed with looser perms, the
  // mode: 0o600 above only applies on creation.
  fs.chmodSync(netrcPath, 0o600);

  core.info(
    `Wrote ~/.netrc entries for ${CACHE_SUBDOMAINS.length} cache subdomains (${apexHost}).`,
  );
}

/**
 * Shell out to mise. Using `spawnSync` with `stdio: 'inherit'` so
 * mise's progress output appears live in the Actions log — critical
 * for long installs where customers watch for stalls.
 *
 * Explicit failure on non-zero exit code (rather than relying on
 * the parent process carrying the exit status) so the error message
 * in Actions logs says "mise install failed" instead of a generic
 * Node unhandled-rejection trace.
 */
function runMiseInstall() {
  core.info("Running `mise install`…");
  const result = spawnSync("mise", ["install"], { stdio: "inherit" });
  if (result.error) {
    if (result.error.code === "ENOENT") {
      throw new Error(
        "mise not found on PATH. Install mise before this action " +
          "(e.g. via jdx/mise-action's version-check step) or set install=false.",
      );
    }
    throw result.error;
  }
  if (result.status !== 0) {
    throw new Error(
      `mise install failed with exit code ${result.status}. See output above.`,
    );
  }
}

main().catch((err) => {
  core.setFailed(err instanceof Error ? err.message : String(err));
});
