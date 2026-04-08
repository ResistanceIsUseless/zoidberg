# Storage v2: SQLite + JSONB Hierarchical Schema

**Status:** Proposed
**Author:** Zoidberg maintainers
**Target:** `internal/store`, `internal/tools/parser.go`, tool manifests
**Schema version:** 1 → 2

---

## 1. Summary

Replace the current flat `findings` table with a hierarchical entity model that
mirrors the real-world structure of reconnaissance data:

```
org → domain → subdomain → port → url
                                   ↓
                              (findings can attach at any level)
```

Each level is a first-class table with foreign keys to its parent. Variable
per-tool enrichment is stored in a JSONB `attrs` column on each row.
Provenance (which tool contributed which attribute, when) is tracked in a
separate audit table. The result: reports can walk the tree in one query, the
gap heuristic can ask sharper questions ("which hosts have no ports scanned?"),
and we keep all of SQLite's operational virtues — single file, pure Go, no
new dependencies.

**This is a focused refactor of `internal/store` and the parser engine. It
does not touch the LLM layer, tool runner, agent loop control flow, or web UI
shell.**

---

## 2. Motivation

### What's wrong with the v1 schema

The current `findings` table is a single flat structure:

```sql
findings(id, session_id, entity_type, value, source_tool, confidence, metadata, created_at)
UNIQUE(session_id, entity_type, value)
```

Every discovered "thing" — domains, IPs, ports, endpoints, vulnerabilities —
lives as a peer row distinguished only by `entity_type`. Relationships between
entities exist only implicitly inside the `metadata` JSON blob, which nothing
indexes or enforces.

This causes four concrete problems:

1. **The gap heuristic is too coarse.** It can ask "how many ports total?" but
   not "how many of our 47 subdomains have zero ports scanned?" — which is the
   question that should actually drive the next tool call.
2. **The context builder can't walk relationships.** "Show the smart LLM the
   3 most interesting endpoints with their host's tech stack and any findings
   on them" requires joining on metadata blobs, which is slow and brittle.
3. **Deduplication is per-(type, value).** Port 443 on host A and port 443 on
   host B can't both exist as distinct findings without smashing them into the
   value string (`"1.2.3.4:443"`), which then breaks any clean query on just
   the port number.
4. **SubScope and WebScope already emit hierarchical JSON.** We're flattening
   structured data on the way in and trying to reconstruct relationships on
   the way out. Worst of both worlds.

### Why not switch to a document database

This was evaluated. The candidates were DuckDB, embedded Postgres
(`fergusstrange/embedded-postgres`), ObjectBox, and BadgerDB. All were
rejected for the same core reason: they violate the project's "minimal by
design, pure Go, single binary, `go install`-able" constraints from the
architecture doc. In particular:

- **DuckDB** requires CGO and is a columnar OLAP engine — wrong shape for our
  OLTP workload, and breaks pure-Go installs.
- **Embedded Postgres** spawns a real Postgres child process, downloads ~50MB
  of binaries on first run, and is unusable on air-gapped pen-test
  environments.
- **ObjectBox / Badger / Bolt** lose SQL and joins; we'd reinvent the
  relational layer in application code.

Meanwhile, since SQLite 3.45 (Jan 2024), SQLite has real binary JSON
(`JSONB`), virtual generated columns over JSON paths, and indexes on those
generated columns. That gives us the document-database property we actually
wanted ("add an index on a JSON field whenever it gets hot, no migration
needed") without leaving our current toolchain.

### Why now

The schema split is cheap to do today and gets more expensive every iteration
the parser writes more data into the v1 layout. Tool manifests for SubScope
and WebScope are about to land more structured output; if we don't fix the
storage shape first, we'll be writing migration code against data that didn't
need to exist in the flat shape to begin with.

---

## 3. Goals and non-goals

### Goals

- Each real-world entity (org, domain, subdomain, port, URL) lives in exactly
  one row, identified by a stable natural key. Repeated discoveries enrich it;
  they do not duplicate it.
- Hierarchy is expressed via foreign keys, walkable with one join per level.
- Variable per-tool enrichment lives in JSONB `attrs` columns, mutated in
  place via SQLite's `jsonb_patch()` and `jsonb_set()` — no read-modify-write
  in Go.
- Findings (vulns, secrets, misconfigs, credentials) are a separate table that
  attaches to whichever level of the tree is most specific.
- Provenance is tracked per-attribute so reports can answer "where did we
  learn this?".
- Reports walk the tree top-down with a recursive CTE or one query per level.
  No path parsing in application code.
- Zero new dependencies. Continue to use `modernc.org/sqlite`.

### Non-goals

- **Cross-session entity merging.** Each session remains fully isolated. The
  same subdomain in two sessions creates two unrelated rows. A global entities
  table is a separate decision.
- **Full attribute history / audit log.** Provenance records "who set this
  path and when," not "what the previous value was." If we need diffing later,
  it's a separate table.
- **Migration of v1 session databases.** This is single-user local tooling.
  We bump the schema version, start fresh, and leave v1 sessions readable
  through a thin compatibility layer if needed.
- **Generic graph / arbitrary edges.** The hierarchy is fixed at five levels.
  No EAV, no edge tables.
- **A second database for blobs.** Raw output stays in the existing
  `raw_output` table.

---

## 4. Schema design

### 4.1 Hierarchy tables

Five entity tables, one row per real-world thing, FKs from child to parent.
All `attrs` columns hold JSONB (BLOB type, populated via the `jsonb()` SQL
function).

```sql
-- Sessions: unchanged from v1 except for schema_version marker.
CREATE TABLE IF NOT EXISTS sessions (
    id              TEXT PRIMARY KEY,
    target          TEXT NOT NULL,
    mode            TEXT NOT NULL,
    objective       TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'running',
    iteration       INTEGER NOT NULL DEFAULT 0,
    schema_version  INTEGER NOT NULL DEFAULT 2,
    created_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- ORG: top of the tree. WHOIS, ASN owner, GitHub org, etc.
-- Often only one per session, but having a real row keeps reports consistent
-- and lets us handle multi-org scope later without a schema change.
CREATE TABLE IF NOT EXISTS orgs (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id  TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    attrs       BLOB NOT NULL DEFAULT (jsonb('{}')),
    first_seen  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_seen   DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(session_id, name)
);

-- DOMAIN: the apex domain. Subdomains hang off this.
-- Registrar, nameservers, dnssec, parent zone data live here.
CREATE TABLE IF NOT EXISTS domains (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id  TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    org_id      INTEGER REFERENCES orgs(id) ON DELETE SET NULL,
    apex        TEXT NOT NULL,
    attrs       BLOB NOT NULL DEFAULT (jsonb('{}')),
    first_seen  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_seen   DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(session_id, apex)
);

-- SUBDOMAIN: one row per FQDN. The apex itself is also stored as a subdomain
-- whose hostname equals its parent domain's apex — avoids special-casing.
-- attrs holds: A/AAAA records, CNAMEs, cloud_provider, ASN, geo, certs, etc.
CREATE TABLE IF NOT EXISTS subdomains (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id  TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    domain_id   INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    hostname    TEXT NOT NULL,
    resolved    INTEGER NOT NULL DEFAULT 0,
    attrs       BLOB NOT NULL DEFAULT (jsonb('{}')),
    first_seen  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_seen   DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(session_id, hostname)
);

-- PORT: an open port on a subdomain. service and product are real columns
-- because the gap heuristic and reports query them constantly. Banner, TLS
-- handshake details, fingerprint hashes go in attrs.
CREATE TABLE IF NOT EXISTS ports (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id    TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    subdomain_id  INTEGER NOT NULL REFERENCES subdomains(id) ON DELETE CASCADE,
    port          INTEGER NOT NULL,
    protocol      TEXT NOT NULL,
    state         TEXT,
    service       TEXT,
    product       TEXT,
    attrs         BLOB NOT NULL DEFAULT (jsonb('{}')),
    first_seen    DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_seen     DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(session_id, subdomain_id, port, protocol)
);

-- URL: a discovered HTTP(S) endpoint. Belongs to a port. Status and method
-- are real columns; headers, body fingerprints, tech, forms go in attrs.
CREATE TABLE IF NOT EXISTS urls (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id  TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    port_id     INTEGER NOT NULL REFERENCES ports(id) ON DELETE CASCADE,
    method      TEXT NOT NULL DEFAULT 'GET',
    url         TEXT NOT NULL,
    status      INTEGER,
    attrs       BLOB NOT NULL DEFAULT (jsonb('{}')),
    first_seen  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_seen   DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(session_id, port_id, method, url)
);
```

### 4.2 Findings table

Findings attach to whichever tree level is most specific. Exactly one anchor
must be set, enforced by a CHECK constraint:

```sql
CREATE TABLE IF NOT EXISTS findings (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id    TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    org_id        INTEGER REFERENCES orgs(id) ON DELETE CASCADE,
    domain_id     INTEGER REFERENCES domains(id) ON DELETE CASCADE,
    subdomain_id  INTEGER REFERENCES subdomains(id) ON DELETE CASCADE,
    port_id       INTEGER REFERENCES ports(id) ON DELETE CASCADE,
    url_id        INTEGER REFERENCES urls(id) ON DELETE CASCADE,
    kind          TEXT NOT NULL,    -- vulnerability | secret | misconfig | credential | info
    severity      TEXT,             -- critical | high | medium | low | info
    title         TEXT NOT NULL,
    source_tool   TEXT NOT NULL,
    confidence    TEXT NOT NULL DEFAULT 'medium',
    attrs         BLOB NOT NULL DEFAULT (jsonb('{}')),
    created_at    DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CHECK (
        (org_id IS NOT NULL) +
        (domain_id IS NOT NULL) +
        (subdomain_id IS NOT NULL) +
        (port_id IS NOT NULL) +
        (url_id IS NOT NULL) = 1
    )
);
```

### 4.3 Provenance table

Per-attribute audit trail. One row per (entity, attr_path, source_tool)
contribution. Polymorphic via `entity_table` + `entity_id` rather than
five separate FK tables — SQLite doesn't support polymorphic FKs and one
provenance table is simpler than five.

```sql
CREATE TABLE IF NOT EXISTS provenance (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id    TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    entity_table  TEXT NOT NULL,    -- 'subdomains' | 'ports' | 'urls' | ...
    entity_id     INTEGER NOT NULL,
    attr_path     TEXT NOT NULL,    -- '$.cloud_provider', '$.headers.server', etc.
    source_tool   TEXT NOT NULL,
    confidence    TEXT NOT NULL DEFAULT 'medium',
    created_at    DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
```

### 4.4 Indexes

Every query the agent and report writer make should hit an index.

```sql
-- Tree walks (parent -> children)
CREATE INDEX IF NOT EXISTS idx_domains_org      ON domains(org_id);
CREATE INDEX IF NOT EXISTS idx_subdomains_dom   ON subdomains(domain_id);
CREATE INDEX IF NOT EXISTS idx_ports_sub        ON ports(subdomain_id);
CREATE INDEX IF NOT EXISTS idx_urls_port        ON urls(port_id);

-- Session-scoped queries (gap heuristic, cost rollups)
CREATE INDEX IF NOT EXISTS idx_subdomains_sess  ON subdomains(session_id);
CREATE INDEX IF NOT EXISTS idx_ports_sess       ON ports(session_id);
CREATE INDEX IF NOT EXISTS idx_urls_sess        ON urls(session_id);
CREATE INDEX IF NOT EXISTS idx_findings_sess    ON findings(session_id, kind, severity);

-- Provenance lookups
CREATE INDEX IF NOT EXISTS idx_provenance_ent   ON provenance(entity_table, entity_id);
```

### 4.5 Generated columns for hot JSON paths

Add these only as queries become hot. They are reversible and require no
data migration. Pattern:

```sql
ALTER TABLE subdomains ADD COLUMN cloud_provider TEXT
    GENERATED ALWAYS AS (json_extract(attrs, '$.cloud_provider')) VIRTUAL;
CREATE INDEX IF NOT EXISTS idx_subdomains_cloud
    ON subdomains(session_id, cloud_provider);
```

Initial set to add at v2 cutover (based on queries the gap heuristic and
context builder already need):

| Table | Column | JSON path | Reason |
|---|---|---|---|
| subdomains | cloud_provider | `$.cloud_provider` | gap heuristic filters by cloud |
| subdomains | asn | `$.asn` | report grouping |
| ports | tls_version | `$.tls.version` | gap heuristic identifies outdated TLS |
| urls | content_type | `$.headers."content-type"` | filtering reports by content type |
| urls | server | `$.headers.server` | tech identification |
| findings | cve | `$.cve` | dedupe and report rollups |

Add more later as patterns emerge. **Rule of thumb:** if `parser.go`,
`decider.go`, or report code calls `json_extract(attrs, '$.X')` in a WHERE
clause more than once, X becomes a generated column.

---

## 5. Enrichment patterns

The defining property of v2: data accumulates on existing rows rather than
creating new ones. Three patterns cover all writes.

### 5.1 Upsert-and-enrich

When a tool reports something about an entity, the operation is "ensure the
row exists, then merge new attrs into it." Single statement, no
read-modify-write in Go:

```sql
INSERT INTO subdomains (session_id, domain_id, hostname, resolved, attrs)
VALUES (?, ?, ?, 1, jsonb(?))
ON CONFLICT(session_id, hostname) DO UPDATE SET
    resolved  = 1,
    last_seen = CURRENT_TIMESTAMP,
    attrs     = jsonb_patch(attrs, jsonb(excluded.attrs))
RETURNING id;
```

`jsonb_patch()` does the merge: existing keys are preserved, new keys are
added, conflicting keys are overwritten by the new value.

### 5.2 Setting one specific path

When you only know one fact:

```sql
UPDATE urls
SET attrs     = jsonb_set(attrs, '$.headers.server', ?),
    last_seen = CURRENT_TIMESTAMP
WHERE id = ?;
```

`jsonb_set()` creates intermediate objects as needed, so even if `attrs` was
`{}` before, `$.headers.server` becomes valid afterward.

### 5.3 Recording provenance

After every meaningful enrichment, write a provenance row:

```sql
INSERT INTO provenance (session_id, entity_table, entity_id, attr_path, source_tool, confidence)
VALUES (?, 'urls', ?, '$.headers.server', 'httpx', 'high');
```

For high-volume bulk dumps (subscope writes 30 fields at once), one
provenance row with `attr_path = '$'` is sufficient and means "this tool
contributed everything under root."

---

## 6. Report query patterns

Three patterns cover almost everything reports need. All defined here so
report code can reuse them rather than reinventing joins.

### 6.1 "Everything we know about subdomain X"

```sql
SELECT
    s.hostname, s.resolved, json(s.attrs) AS subdomain_attrs,
    p.port, p.protocol, p.service, p.product, json(p.attrs) AS port_attrs,
    u.url, u.method, u.status, json(u.attrs) AS url_attrs
FROM subdomains s
LEFT JOIN ports p ON p.subdomain_id = s.id
LEFT JOIN urls  u ON u.port_id      = p.id
WHERE s.session_id = ? AND s.hostname = ?
ORDER BY p.port, u.url;
```

`json(...)` converts JSONB blobs back to text for display. Inside the agent
loop we use `json_extract()` for specific paths instead.

### 6.2 "All findings on this subdomain and everything below it"

```sql
SELECT
    f.kind, f.severity, f.title, f.source_tool, json(f.attrs) AS finding_attrs,
    COALESCE(u.url, s2.hostname || ':' || p.port, s.hostname) AS anchor
FROM findings f
LEFT JOIN urls       u  ON u.id  = f.url_id
LEFT JOIN ports      p  ON p.id  = COALESCE(f.port_id, u.port_id)
LEFT JOIN subdomains s2 ON s2.id = COALESCE(f.subdomain_id, p.subdomain_id)
LEFT JOIN subdomains s  ON s.id  = ?
WHERE f.session_id = ?
  AND (f.subdomain_id = s.id OR p.subdomain_id = s.id OR s2.id = s.id)
ORDER BY
    CASE f.severity
        WHEN 'critical' THEN 0 WHEN 'high' THEN 1
        WHEN 'medium'   THEN 2 WHEN 'low'  THEN 3
        ELSE 4
    END;
```

### 6.3 "Walk the whole tree for one org"

Recursive CTE flattens the hierarchy in a single query. Output is the source
material for HTML reports, JSON dumps, or terminal outline rendering.

```sql
WITH RECURSIVE tree AS (
    SELECT 'org' AS level, id, name AS label, NULL AS parent_id, 0 AS depth
    FROM orgs WHERE session_id = ? AND id = ?
    UNION ALL
    SELECT 'domain', d.id, d.apex, d.org_id, 1
    FROM domains d JOIN tree t ON d.org_id = t.id WHERE t.level = 'org'
    UNION ALL
    SELECT 'subdomain', s.id, s.hostname, s.domain_id, 2
    FROM subdomains s JOIN tree t ON s.domain_id = t.id WHERE t.level = 'domain'
    UNION ALL
    SELECT 'port', p.id, p.port || '/' || p.protocol, p.subdomain_id, 3
    FROM ports p JOIN tree t ON p.subdomain_id = t.id WHERE t.level = 'subdomain'
    UNION ALL
    SELECT 'url', u.id, u.url, u.port_id, 4
    FROM urls u JOIN tree t ON u.port_id = t.id WHERE t.level = 'port'
)
SELECT level, depth, label FROM tree ORDER BY depth, label;
```

---

## 7. Parser / extractor changes

Tool manifests grow two fields per extractor:

```yaml
parsing:
  extractors:
    resolved_domains:
      enabled: true
      json_path: ".resolved_domains[]"
      target_table: subdomains       # NEW: which table to upsert into
      natural_key: ".domain"         # NEW: which JSON field is the unique key
      attr_mapping:                  # field -> JSON path inside attrs blob
        a_records:        ".dns_records.A"
        cnames:           ".dns_records.CNAME"
        cloud_provider:   ".dns_records.CLOUD_SERVICE"
```

Parser engine (`internal/tools/parser.go`) gains a single dispatch function
that routes each extracted record to the appropriate upsert helper based on
`target_table`. No new packages, no new files outside `internal/store`.

Tools that produce findings (nuclei, trufflehog, semgrep) declare
`target_table: findings` and an anchor hint indicating which level the
finding attaches to (`anchor: url` / `anchor: port` / `anchor: subdomain`).

---

## 8. Code changes

### 8.1 New / modified files

| File | Change | Notes |
|---|---|---|
| `internal/store/store.go` | Modified | Add `initV2()`, keep `initV1()` as fallback. Pick via `PRAGMA user_version`. |
| `internal/store/upsert.go` | **New** | Five upsert helpers: `UpsertOrg`, `UpsertDomain`, `UpsertSubdomain`, `UpsertPort`, `UpsertURL`. Plus `InsertFinding` and `RecordProvenance`. |
| `internal/store/queries.go` | **New** | The three report query patterns from §6, plus the gap heuristic queries from §8.2. Centralized so report code and agent code share them. |
| `internal/tools/parser.go` | Modified | Add dispatch on `target_table`. Each branch calls the matching `store.Upsert*` helper. |
| `internal/agent/decider.go` | Modified | Rewrite gap heuristic queries to use the new joins (see §8.2). |
| `internal/agent/context.go` | Modified | Notable-items selection uses joined queries instead of metadata blob parsing. |
| `tools/*.yaml` | Modified | Add `target_table` and `natural_key` to extractors. Start with subscope, webscope, nmap, httpx, nuclei. |

**File count delta: +2 Go files, ~6 modified.** Stays within the project's
"minimal by design" constraint.

### 8.2 Gap heuristic queries

The win the schema delivers most directly. New queries the gap heuristic can
ask:

```sql
-- Subdomains discovered but never resolved
SELECT id, hostname FROM subdomains
WHERE session_id = ? AND resolved = 0;

-- Subdomains resolved but never port-scanned
SELECT s.id, s.hostname FROM subdomains s
LEFT JOIN ports p ON p.subdomain_id = s.id
WHERE s.session_id = ? AND s.resolved = 1 AND p.id IS NULL;

-- Web ports (80/443/8080/8443) with no URLs discovered yet
SELECT p.id, s.hostname, p.port FROM ports p
JOIN subdomains s ON s.id = p.subdomain_id
LEFT JOIN urls u ON u.port_id = p.id
WHERE p.session_id = ?
  AND p.port IN (80, 443, 8080, 8443)
  AND p.state = 'open'
  AND u.id IS NULL;

-- URLs returning interesting status codes that haven't been deep-crawled
-- (the "deep-crawled" flag lives in attrs as $.crawled = true)
SELECT id, url FROM urls
WHERE session_id = ?
  AND status IN (200, 401, 403)
  AND json_extract(attrs, '$.crawled') IS NULL;
```

Each one drives a meaningfully better tool selection prompt than the v1
"have 47 domains, 0 ports total" rollup.

### 8.3 Migration strategy

- **No data migration.** Bump `PRAGMA user_version` from 1 to 2 on new
  databases. Existing v1 session files remain readable through a thin
  read-only compatibility shim if the UI needs them.
- Old `findings` table is **not** dropped — it stays in the v1 init function
  so v1 sessions still work. New sessions never touch it.
- Schema selection happens at session-database open time:
  ```go
  // Pseudo-code in store.Open
  var version int
  db.QueryRow("PRAGMA user_version").Scan(&version)
  switch version {
  case 0:
      initV2(db)        // brand new database
      db.Exec("PRAGMA user_version = 2")
  case 1:
      // legacy v1 session — read-only compat mode
  case 2:
      // already on v2, no-op
  default:
      return fmt.Errorf("unknown schema version %d", version)
  }
  ```

---

## 9. Explicit deferrals

These are useful but **not blocking** and should be left as stubs in code:

```go
// TODO(zoidberg): cross-session entity merging is not implemented.
// Right now each session is fully isolated — the same subdomain discovered in
// two different sessions creates two unrelated rows. When we want historical
// "have we seen this host before?" we'll need either a global entities table
// keyed on hostname, or a periodic merge job. Out of scope for v2.

// TODO(zoidberg): provenance currently records (entity, attr_path, tool) but
// not the previous value. If we ever need a full audit log of "this header
// changed from X to Y between scans," we'll need a separate history table.
// Don't add it speculatively.

// TODO(zoidberg): findings deduplication across runs is not handled. Two
// nuclei runs against the same target will create two finding rows even if
// they're identical. Decide whether to dedupe at write time (UNIQUE constraint
// on session + url_id + title) or at report time (GROUP BY).

// TODO(zoidberg): IP entities are not first-class. They live as values inside
// subdomains.attrs.$.a_records. If we ever need to scan an IP that has no
// associated hostname (CIDR pentest mode), we may need an `ips` table or to
// allow ports to attach directly to a synthetic subdomain whose hostname is
// the IP literal. The latter is probably enough.
```

---

## 10. Risks and mitigations

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| `modernc.org/sqlite` ships an old SQLite without JSONB | Low | High | Verify `SELECT sqlite_version() >= '3.45'` at store init; fail loudly with upgrade instructions |
| `jsonb_patch()` overwrites a key we wanted to preserve as a list | Medium | Medium | For fields that should accumulate (e.g. `a_records`), use a custom merge in the upsert helper rather than relying on `jsonb_patch` defaults |
| Tool manifest changes break existing tool integrations | Medium | Low | Default `target_table` to `findings` if missing, log a deprecation warning. Lets old manifests keep working until they're updated. |
| CHECK constraint on findings (exactly-one-anchor) is too strict | Low | Medium | If a real case emerges where a finding genuinely belongs at multiple levels, relax to "at least one" and add a `primary_anchor` column |
| Generated columns + indexes balloon database size | Low | Low | Only add generated columns for hot paths (§4.5 rule of thumb). VIRTUAL columns are zero-storage by definition. |
| Recursive CTE for tree walks is slow on large sessions | Low | Medium | Worst case, denormalize a `path` materialized column on each table. Don't optimize until we see it. |

---

## 11. Implementation order

One PR, focused. Each step is independently testable.

1. **Add v2 init function and upsert helpers** to `internal/store`. Write the
   five `Upsert*` helpers and `InsertFinding` / `RecordProvenance`. Unit-test
   them against an in-memory SQLite. *No callers yet.*
2. **Centralize report queries** in `internal/store/queries.go` with the three
   patterns from §6 and the gap heuristic queries from §8.2. *Still no
   callers.*
3. **Update `parser.go`** to dispatch on `target_table`. Add a default branch
   that falls back to a v1-style write for any extractor that hasn't been
   updated yet, with a deprecation log line.
4. **Update tool manifests** for subscope, webscope, nmap, httpx, and nuclei
   to declare `target_table` and `natural_key`. These are the highest-value
   tools and cover all five entity tables.
5. **Rewrite gap heuristic queries** in `decider.go` to use the new joined
   queries. This is where the win becomes visible — the cheap LLM starts
   getting sharper gap signals immediately.
6. **Update context builder** notable-items selection to use joins instead of
   metadata blob parsing.
7. **Wire up report endpoints** (or write the first ones if they don't exist
   yet) using the centralized queries from step 2.

After step 5, the agent loop is running on v2 end-to-end. Steps 6 and 7 are
quality-of-life improvements that can land in follow-up PRs if needed.

---

## 12. Open questions

Things worth deciding before implementation but not blocking the design:

- **Should `apex` on the domains table be the registrable domain (eTLD+1) or
  whatever the tool reports?** Lean toward eTLD+1 via a public suffix list,
  computed at insert time. Avoids `co.uk` confusion.
- **Where do we store certificate data?** Almost certainly on `ports.attrs`
  rather than its own table — certs are tied to a specific TLS-bearing
  service, not to a hostname. Worth confirming during step 4.
- **Should provenance be optional?** Adding a row per attribute write is
  cheap but not free. Suggest making it default-on but allow extractors to
  opt out via `record_provenance: false` for noisy bulk extractors.
- **How does the existing `tool_runs` / `raw_output` / `llm_calls` tables
  relate to v2?** They don't. They stay exactly as they are. v2 is purely
  about how findings and entities are stored.
