---
name: common-paths-probing
description: Phase 2 web enumeration — given a fingerprinted stack,
  probe the standard paths every implementation of that stack exposes.
  Triggers automatically after http-fingerprint-and-pivot identifies a
  web stack and before tech-stack-cve-lookup. Covers the pentester
  short-list (well-known endpoints, framework-specific admin paths,
  common credential leak locations) and the pivot logic when each path
  responds. Do NOT use for non-web targets, for hosts where no stack
  was identified (fingerprint first), or as a substitute for fuzz
  enumeration of unknown surface (use ffuf for that).
tools_required: [fieldkit-mcp]
---

# Common Paths Probing

Every web stack exposes a known set of paths. Some are standard
across all stacks (`/robots.txt`, `/.well-known/`); others are
specific to the stack (`/wp-admin/` only on WordPress). Senior
pentesters check the universal list once per host and the
stack-specific list once per fingerprinted stack. This skill is
that checklist with pivot logic.

## Universal — check on every web host

Run a HEAD request against each, note status and any unusual
headers. A 200 or 301 means the path exists; a 403 often means it
exists but is restricted (still a finding for some paths).

| Path | What it tells you |
|---|---|
| `/robots.txt` | Disallowed paths often reveal admin URLs, dev environments, sensitive directories |
| `/sitemap.xml` | URL inventory the site advertises; pivot to entries you didn't otherwise discover |
| `/security.txt` | Bug bounty contact + scope hints; may reveal disclosure policy |
| `/.well-known/security.txt` | Same as above, RFC-compliant location |
| `/.well-known/openid-configuration` | OAuth/OIDC endpoints; pivot to auth flow analysis |
| `/.well-known/host-meta` | Cross-domain metadata; sometimes exposes internal hostnames |
| `/.git/config` | Exposed git directory — clone the repo if reachable |
| `/.svn/entries` / `/.hg/store/` | Other VCS exposures |
| `/.env` / `/.env.local` / `/.env.production` | Environment files with secrets, common misconfig |
| `/.DS_Store` | Mac metadata; can disclose directory contents |
| `/composer.json` / `/composer.lock` | PHP dependency disclosure |
| `/package.json` | Node dependency disclosure |
| `/server-status` / `/server-info` | Apache mod_status; often leaks request headers including auth |
| `/phpinfo.php` / `/info.php` | PHP info dump |
| `/elmah.axd` / `/trace.axd` | ASP.NET error log + trace exposure |
| `/api/swagger.json` / `/swagger-ui/` | API contract; pivot to per-endpoint testing |
| `/graphql` / `/graphiql` | GraphQL endpoint; introspection often enabled |
| `/actuator/health` / `/actuator/env` | Spring Boot actuators; env often leaks secrets |
| `/metrics` | Prometheus endpoint; can leak internal metric labels (hostnames, versions) |
| `/console` | Werkzeug/Flask debug console — RCE if exposed |

## Stack-specific paths

### WordPress

| Path | Pivot |
|---|---|
| `/wp-login.php` | Login page; check for username enumeration via response timing |
| `/wp-admin/install.php` | Indicates fresh/incomplete install — sometimes RCE-able |
| `/wp-json/wp/v2/users` | User enumeration via REST API (often unrestricted) |
| `/wp-json/wp/v2/pages?per_page=100` | Content enumeration including drafts |
| `/wp-content/plugins/` | Plugin directory; if listing enabled, enumerate installed plugins |
| `/wp-content/uploads/` | Upload directory; check for sensitive file uploads |
| `/readme.html` | WordPress version disclosure |
| `/xmlrpc.php` | XML-RPC endpoint; often enabled, can be abused for amplification or brute force |

### Drupal

| Path | Pivot |
|---|---|
| `/CHANGELOG.txt` | Version disclosure |
| `/user/login` | Login page |
| `/user/register` | Registration; check if open |
| `/?q=admin/config` | Admin redirect; tells you if user is admin |
| `/sites/default/files/` | Public files dir |
| `/UPGRADE.txt` | Often confirms minor version |

### Spring Boot

| Path | Pivot |
|---|---|
| `/actuator` | Actuator index; lists exposed endpoints |
| `/actuator/env` | Environment variables — often contains secrets |
| `/actuator/heapdump` | Heap dump download — credentials in memory |
| `/actuator/jolokia` | JMX over HTTP; RCE if exposed |
| `/actuator/mappings` | All registered routes |

### Jenkins

| Path | Pivot |
|---|---|
| `/script` | Groovy console — RCE if reachable without auth |
| `/jnlpJars/jenkins-cli.jar` | CLI jar download; verifies Jenkins identity |
| `/securityRealm/user/admin/api/json` | User API; enumerate accounts |
| `/asynchPeople/api/json` | Build user list |

### Tomcat

| Path | Pivot |
|---|---|
| `/manager/html` | Manager app; often default creds (`tomcat:tomcat`, `admin:admin`) |
| `/host-manager/html` | Host manager; default creds same |
| `/examples/jsp/` | Default examples; some have known XSS |

### IIS / ASP.NET

| Path | Pivot |
|---|---|
| `/iisstart.htm` | Default IIS install page — confirms default config |
| `/aspnet_client/` | ASP.NET client scripts dir; sometimes traversal |
| `/.git/config` | Git often shipped accidentally to wwwroot |

## Pivot rules

After each path responds, the LLM should already know the next move:

- Any path returning the actual file (200 with content) for a
  config/env file → extract values, append findings to
  `$AUDIT_DIR/findings.jsonl` immediately, then check whether the
  values enable lateral pivoting (DB creds → DB connection test if
  in scope, API keys → API call test).
- A 403 on a sensitive path → still record as finding ("path exists
  but restricted"); attempt access via known bypasses (trailing
  slash, `..` traversal, case variation, header tricks) only if
  scope allows.
- A 301/302 to login → record the auth scheme; pivot to auth flow
  analysis if pentest mode permits.
- An open management endpoint (Jenkins `/script`, Spring
  `/actuator/env`, Tomcat manager) → critical finding, verify with
  a benign call and record before any further action.

## Hard rules

- One pass per host. Do not re-probe the universal list every time
  you discover a new fingerprint on the same host.
- HEAD before GET when checking existence — saves bandwidth and
  some servers behave differently.
- Never submit credentials, never POST payloads, never invoke any
  destructive endpoint during this phase. Probing is read-only
  enumeration; verification of exploits belongs to Phase 3.
- For paths that return secrets, treat the secret as in-scope
  evidence only. Do not use the secret to access other systems
  unless those systems are in scope.

## When this phase is complete

Every universal path has been checked on every in-scope live host.
Stack-specific paths have been checked for every identified stack.
All hits are appended to the findings file. Hand off to
`tech-stack-cve-lookup` if any version was identified during
fingerprinting or path probing.
