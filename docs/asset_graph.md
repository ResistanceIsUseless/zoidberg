# Asset Graph Model Reference

Zoidberg maintains a Neo4j property graph that models the attack surface as
interconnected assets. The graph serves three purposes:

1. **Pipeline coverage tracking** -- which assets have been processed by which stages
2. **Report generation** -- hierarchical queries (apex -> subdomain -> host -> port -> finding)
3. **Cyclical discovery** -- back-edges trigger re-processing of earlier pipeline stages

## Node Labels

15 node types represent discovered assets and metadata:

| Label         | Unique Key   | Description                                          |
|---------------|-------------|------------------------------------------------------|
| `Apex`        | `name`       | Root/registrable domain (e.g. `example.com`)         |
| `Subdomain`   | `name`       | Hostname under an apex (e.g. `www.example.com`)      |
| `Host`        | `ip`         | IP address with resolved context                     |
| `Port`        | `id`         | Open port (composite: `ip:number:proto`)             |
| `Service`     | `id`         | Software on a port (composite: `ip:port:svcname`)    |
| `URL`         | `full`       | Discovered URL path                                  |
| `Parameter`   | `id`         | URL query parameter (composite: `url?paramname`)     |
| `Certificate` | `sha256`     | TLS certificate by SHA-256 fingerprint               |
| `ASN`         | `number`     | Autonomous system number                             |
| `Email`       | `address`    | Discovered email address                             |
| `Repo`        | `url`        | Code repository URL                                  |
| `Bucket`      | `name`       | Cloud storage bucket (S3, Azure Blob, GCS)           |
| `Finding`     | `id`         | Security finding / vulnerability                     |
| `Stage`       | `id`         | Pipeline stage (for completion tracking)             |
| `Scan`        | `id`         | Scan session (provenance)                            |

### Common Properties

All nodes carry:
- `first_seen` -- timestamp of initial creation
- `last_seen` -- timestamp of most recent update
- `scan_id` -- session that created/updated this node
- `last_stage` -- most recent pipeline stage that touched this node
- `completed_stages` -- array of stage IDs that have processed this node

## Relationship Types

### Forward Edges (Pipeline DAG)

| Relationship     | Source -> Target       | Description                                |
|-----------------|------------------------|--------------------------------------------|
| `HAS_SUBDOMAIN` | Apex -> Subdomain      | Apex domain owns this subdomain            |
| `RESOLVES_TO`   | Subdomain -> Host      | DNS A/AAAA resolution                      |
| `CNAME`         | Subdomain -> Subdomain | DNS CNAME chain                            |
| `EXPOSES`       | Host -> Port           | Host has this open port                    |
| `RUNS`          | Port -> Service        | Port runs this service                     |
| `SERVES`        | Service -> URL         | Service serves this URL                    |
| `HAS_PARAMETER` | URL -> Parameter       | URL has this query parameter               |
| `PRESENTS`      | Host -> Certificate    | Host presents this TLS certificate         |
| `IN_ASN`        | Host -> ASN            | Host belongs to this autonomous system     |
| `OWNS_EMAIL`    | Apex -> Email          | Apex domain owns this email                |
| `HAS_REPO`      | Apex -> Repo           | Apex domain has this code repository       |
| `HAS_BUCKET`    | Apex -> Bucket         | Apex domain has this cloud bucket          |
| `HAS_FINDING`   | Host/Service/URL -> Finding | Finding attached to this asset        |
| `DISCOVERED_BY` | Node -> Scan           | Provenance: which scan discovered this     |
| `OBSERVED_IN`   | Node -> Stage          | Which pipeline stage produced this         |

### Cyclical Back-Edges

These relationships represent discoveries that feed back into earlier pipeline stages:

| Relationship     | Source -> Target       | Trigger                                    |
|-----------------|------------------------|--------------------------------------------|
| `SAN_REVEALED`  | Certificate -> Subdomain | TLS SAN field reveals new hostname       |
| `PTR_REVEALED`  | Host -> Subdomain      | Reverse DNS reveals new hostname           |
| `JS_REFERENCED` | URL -> Subdomain       | JavaScript source references new host      |
| `SMB_REVEALED`  | Service -> Subdomain   | SMB service reveals Windows hostname       |
| `REDIRECT_TO`   | URL -> URL             | HTTP redirect chain                        |
| `SSRF_REVEALED` | Finding -> Subdomain   | SSRF vulnerability reveals new hostname    |
| `KEY_UNLOCKS`   | Finding -> Apex        | Discovered credential unlocks new domain   |

## Graph Population

Two paths exist for writing to the graph:

### Path A: Tool-Specific Emitters (Preferred)

Raw tool stdout bytes go directly to a tool-specific `GraphEmitter` that
understands the tool's native output format.

```
raw stdout --> EmitterRegistry.Get(toolName) --> Emitter.Emit()
           --> EmitResult{Nodes, Rels, CyclicalTriggers}
           --> Store.UpsertNodes() / UpsertRelationships()
           --> cyclicalCallback(triggers) --> Engine.ResetPass()
```

13 built-in emitters:

| Emitter            | Tool        | Format         | Creates                                              |
|--------------------|-------------|----------------|------------------------------------------------------|
| `SubfinderEmitter` | subfinder   | JSONL          | Subdomain + Apex, HAS_SUBDOMAIN                     |
| `DnsxEmitter`      | dnsx        | JSONL          | Subdomain + Host from A/AAAA/CNAME/PTR/MX/NS        |
| `NaabuEmitter`     | naabu       | JSONL          | Host + Port, EXPOSES                                 |
| `NmapEmitter`      | nmap        | Plain text     | Host + Port + Service, RESOLVES_TO/EXPOSES/RUNS      |
| `HttpxEmitter`     | httpx       | JSONL          | URL + host chain, unique header computation          |
| `NucleiEmitter`    | nuclei      | JSONL          | Finding with severity/template, HAS_FINDING          |
| `TrufflehogEmitter`| trufflehog  | JSONL          | Finding (credential), verified status                |
| `KatanaEmitter`    | katana      | JSONL          | URL with method/tag/source, JS-referenced triggers   |
| `WaybackurlsEmitter`| waybackurls| Plain text     | URL nodes, `.js` flagged as `is_script`              |
| `FfufEmitter`      | ffuf        | JSON           | URL with status/length, REDIRECT_TO rels             |
| `TlsxEmitter`     | tlsx        | JSONL          | Certificate + PRESENTS, SAN_REVEALED triggers        |
| `GowitnessEmitter` | gowitness   | JSONL/JSON     | URL with screenshot paths, titles, status codes      |
| `ArjunEmitter`     | arjun       | JSON           | URL + Parameter, HAS_PARAMETER                       |

Emitters can do cross-record analysis (e.g., httpx computes unique headers
across all URLs per host) and produce `CyclicalTrigger` structs that signal
the pipeline engine to re-process earlier stages.

### Path B: Generic Mapper (Fallback)

For tools without a dedicated emitter, pre-parsed `Finding` records are mapped
to graph nodes/relationships:

```
store.Finding --> MapFinding() --> MappedResult{Nodes, Rels}
              --> Store.UpsertNodes() / UpsertRelationships()
```

The generic mapper handles 16 entity types: `subdomain`, `ip`, `dns_record`,
`port`, `service`, `endpoint`/`url`, `domain`, `email`, `technology`,
`vulnerability`, `credential`/`secret`, `cloud_service`, `tls_endpoint`,
`javascript_source`, `request_param`, `form`.

Key difference: the generic mapper does NOT produce `CyclicalTrigger` structs,
so it cannot signal the pipeline to re-queue earlier stages.

## Upsert Semantics

All writes use `MERGE` (upsert) to prevent duplicates:

### Node Upsert

```cypher
MERGE (n:Subdomain {name: $key})
ON CREATE SET n += $props, n.first_seen = $now, n.last_seen = $now
ON MATCH SET n += $props, n.last_seen = $now
```

- `first_seen` is set only on creation
- `last_seen` is always updated
- `scan_id` and `last_stage` are auto-injected
- Batch upserts use `UNWIND` grouped by `(label, key)` for performance

### Relationship Upsert

```cypher
MATCH (a:Subdomain {name: $fval})
MATCH (b:Host {ip: $tval})
MERGE (a)-[r:RESOLVES_TO]->(b)
SET r += $props
```

### Stage Completion

```cypher
MATCH (n:Host {ip: $val})
SET n.completed_stages = CASE
  WHEN n.completed_stages IS NULL THEN [$stage]
  WHEN NOT $stage IN n.completed_stages THEN n.completed_stages + $stage
  ELSE n.completed_stages
END
```

Idempotent append of stage IDs to the node's `completed_stages` array.

## Schema Constraints and Indexes

Each node label has a uniqueness constraint on its natural key:

```cypher
CREATE CONSTRAINT IF NOT EXISTS FOR (n:Apex) REQUIRE n.name IS UNIQUE;
CREATE CONSTRAINT IF NOT EXISTS FOR (n:Subdomain) REQUIRE n.name IS UNIQUE;
CREATE CONSTRAINT IF NOT EXISTS FOR (n:Host) REQUIRE n.ip IS UNIQUE;
-- ... etc for all 15 labels
```

Performance indexes on: `Finding.severity`, `Finding.validated`,
`Subdomain.apex`, `URL.(host, port)`, temporal `first_seen` on
Subdomain/Host/URL, `scan_id` on Subdomain/Host/Finding.

## Example Cypher Queries

### Full Host Subtree (the "Money Query")

Single round-trip for a complete per-host report block:

```cypher
MATCH (sub:Subdomain {name: $subdomain})-[:RESOLVES_TO]->(h:Host)
OPTIONAL MATCH (h)-[:IN_ASN]->(asn:ASN)
OPTIONAL MATCH (h)-[:PRESENTS]->(cert:Certificate)
OPTIONAL MATCH (sub)-[:CNAME*1..5]->(cname_target:Subdomain)
OPTIONAL MATCH (other_sub:Subdomain)-[:RESOLVES_TO]->(h)
  WHERE other_sub.name <> sub.name
OPTIONAL MATCH (h)-[:EXPOSES]->(p:Port)-[:RUNS]->(svc:Service)
OPTIONAL MATCH (svc)-[:SERVES]->(u:URL)
OPTIONAL MATCH (h)-[:HAS_FINDING]->(hf:Finding)
OPTIONAL MATCH (svc)-[:HAS_FINDING]->(sf:Finding)
OPTIONAL MATCH (u)-[:HAS_FINDING]->(uf:Finding)
WITH h, asn, cert, sub,
     collect(DISTINCT cname_target.name) AS cname_chain,
     collect(DISTINCT other_sub.name) AS also_resolves,
     collect(DISTINCT {number: p.number, proto: p.proto, ...}) AS ports,
     collect(DISTINCT {path: u.path, full: u.full, ...}) AS urls,
     collect(DISTINCT hf) + collect(DISTINCT sf) + collect(DISTINCT uf) AS raw_findings
RETURN h.ip AS ip, ..., ports, urls,
       [f IN raw_findings WHERE f IS NOT NULL | {id: f.id, ...}] AS findings
```

### Pipeline Coverage Gaps

Find hosts that haven't been processed by a stage:

```cypher
MATCH (h:Host)
WHERE h.scan_id = $scanID
  AND NOT 'service' IN coalesce(h.completed_stages, [])
RETURN h.ip AS ip
```

### Stage Coverage Percentage

```cypher
MATCH (n:Host)
WHERE n.scan_id = $scanID
WITH count(n) AS total,
     sum(CASE WHEN 'ip_host' IN coalesce(n.completed_stages, []) THEN 1 ELSE 0 END) AS completed
RETURN total, completed
```

### Unresolved Subdomains

```cypher
MATCH (sub:Subdomain)
WHERE sub.scan_id = $scanID
  AND NOT (sub)-[:RESOLVES_TO]->(:Host)
RETURN sub.name AS name ORDER BY sub.name
```

### Orphan Hosts (No Subdomain)

```cypher
MATCH (h:Host)
WHERE h.scan_id = $scanID
  AND NOT (:Subdomain)-[:RESOLVES_TO]->(h)
RETURN h.ip AS ip ORDER BY h.ip
```

### Validated Findings by Severity

```cypher
MATCH (f:Finding)
WHERE f.scan_id = $scanID AND f.validated = true
RETURN f ORDER BY
  CASE f.severity
    WHEN 'critical' THEN 0 WHEN 'high' THEN 1
    WHEN 'medium' THEN 2 WHEN 'low' THEN 3
    ELSE 4
  END
```

### New Assets Since Timestamp

```cypher
MATCH (n)
WHERE n.first_seen >= $since
  AND labels(n)[0] IN ['Apex','Subdomain','Host','Port','Service','URL','Certificate','Finding']
RETURN labels(n)[0] AS label, COALESCE(n.name, n.ip, n.full, n.id) AS val
ORDER BY n.first_seen
```

## Graph Hierarchy

The primary traversal path for reports follows this hierarchy:

```
Apex
 └── Subdomain  ──RESOLVES_TO──>  Host
      │                             ├── Port  ──RUNS──>  Service  ──SERVES──>  URL
      │                             │                                           └── Parameter
      │                             ├── Certificate
      │                             ├── ASN
      │                             └── Finding (host-level)
      └── CNAME ──> Subdomain                   └── Finding (service-level)
                                                          └── Finding (URL-level)
```

Back-edges (SAN_REVEALED, PTR_REVEALED, JS_REFERENCED, etc.) create cross-links
that expand the graph laterally as new assets are discovered during scanning.
