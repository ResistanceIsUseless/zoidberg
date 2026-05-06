---
name: http-fingerprint-and-pivot
description: Phase 1-2 depth procedure for HTTP targets. Triggers
  whenever a live HTTP endpoint is identified (curl returns 2xx/3xx,
  httpx confirms a service, or a URL is provided directly). Walks the
  LLM through header inspection, body inspection, framework
  fingerprinting, and the pivot decisions ("you saw PHP/5.4, now do
  X"). Do NOT use for non-HTTP services (use protocol-specific probes),
  for hosts already fingerprinted in this session (one pass is enough),
  or for code review of repo URLs (those are not HTTP targets).
tools_required: [fieldkit-mcp]
---

# HTTP Fingerprint and Pivot

A live HTTP endpoint is one of the most information-rich targets in
any engagement. The headers and the first 50KB of body usually tell
you the stack, version, framework, deployment platform, and at least
two pivot directions. This skill is the procedure.

## Step 1 — Headers

Run `curl -sI -L <url>` and read every line. Note specifically:

- **Server** — the front-end. `nginx`, `Apache`, `cloudflare`, `AWS
  ALB`, `Caddy`. Each implies a different operational pattern.
- **X-Powered-By** — the backend hint. `PHP/5.4`, `Express`,
  `ASP.NET`, `PleskLin`. Often left enabled in misconfigured stacks
  and almost always honest when present.
- **Set-Cookie names** — `JSESSIONID` (Java), `PHPSESSID` (PHP),
  `connect.sid` (Express), `csrftoken` (Django), `ARRAffinity`
  (Azure App Service), `_rails_session` (Rails).
- **X-AspNet-Version** / **X-AspNetMvc-Version** — direct version
  disclosure.
- **X-Generator** — common in CMS deployments (Drupal, often).
- **X-Drupal-Cache** / **X-Varnish** / **X-Magento-*** — cache
  layer fingerprints.
- **CSP, HSTS, X-Frame-Options, Permissions-Policy** — note
  presence and quality. Missing or weak CSP is a finding.
- **Content-Security-Policy** — read the policy. `unsafe-inline`,
  `unsafe-eval`, broad `*` sources are findings.
- **Access-Control-Allow-Origin** — `*` with credentials is a
  finding; reflected origin without validation is a finding.
- **Server-Timing** / **X-Backend-Server** — internal hostnames
  often leak here.

## Step 2 — Body

Pull the homepage with `curl -sL <url> | head -c 50000`. Look for:

- `<meta name="generator" content="...">` — direct CMS/framework ID.
- HTML comments mentioning framework, version, build.
- JS bundle paths (`/wp-includes/`, `/static/admin/`, `/sites/all/`,
  `/_next/`, `/dist/`) — directory naming conventions identify the
  stack even when banners don't.
- Inline `<script>` blocks referencing global config objects
  (`window.__INITIAL_STATE__`, `wpApiSettings`, `Drupal.settings`).
- Form action URLs (`/wp-login.php`, `/admin/login`,
  `/user/login`, `/auth/oauth/authorize`).
- Error pages with stack traces (force a 404 by hitting
  `/<random>` and read the response).

## Step 3 — Pivot decisions

For each fingerprint, the LLM should already know the next step.
Common pivots:

- **WordPress identified** → check `/wp-json/wp/v2/users` (user
  enumeration), `/wp-content/plugins/` directory listing, common
  plugin paths, version via `/readme.html`.
- **Drupal identified** → check `/CHANGELOG.txt` for version,
  `/user/login`, `/?q=node/1` for SQL injection patterns.
- **Apache exposed `mod_status`** → check `/server-status` and
  `/server-info`.
- **PHP version disclosed (any 5.x or 7.0-7.3)** → look up CVEs at
  this version via `tech-stack-cve-lookup`.
- **`X-AspNet-Version` disclosed** → check `/elmah.axd`,
  `/trace.axd`, `/.git/config` (often shipped to IIS by accident).
- **Cloudflare in front** → consider origin discovery via
  Censys/SecurityTrails historical data; never assume the WAF blocks
  everything.
- **Framework with default credentials known** (Tomcat manager,
  Jenkins setup wizard, ElasticSearch with no auth) → verify the
  default-cred attempt is in scope before testing.
- **No CSP/HSTS/etc. headers** → record as finding(s) but lower
  priority than verifiable RCE-class issues.

## Step 4 — Record what you learned

Append a fingerprint record to the audit log so later phases can
reference it without re-probing:

    {"phase":"fingerprint","entity_type":"stack","value":"<stack>",
     "asset":"<url>","evidence":"<header or body excerpt>",
     "source":"bash:curl"}

If you identified a version, also append:

    {"phase":"fingerprint","entity_type":"version","value":"<X.Y.Z>",
     "asset":"<url>","evidence":"<header line>","source":"bash:curl"}

The `tech-stack-cve-lookup` skill consumes these records.

## Hard rules

- Never skip the headers step. Even if httpx already ran, re-curl
  for verification — httpx may have followed redirects you wanted to
  see.
- Never assume the first response is representative. Try a
  forced-404 URL and a HEAD request as well; some apps disclose
  more on errors than on success.
- Never run intrusive checks (login attempts, payload injection,
  brute-force) during fingerprinting. Fingerprint is read-only;
  intrusive belongs to Phase 3 verify.
- Always validate scope on the URL before the first curl. Yes, even
  the headers request counts as an external call.

## When this phase is complete

A stack name (and ideally a version) is in the audit log for every
live HTTP host in scope. Hand off to `common-paths-probing` for the
per-stack path checklist, then to `tech-stack-cve-lookup` if a
version was identified.
