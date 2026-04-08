// schema.cypher — Neo4j constraints and indexes for the asset graph.
// Applied by Store.initSchema() on startup.
//
// Uniqueness constraints enforce data integrity.
// Indexes accelerate session-scoped and report queries.

// ── Uniqueness constraints ────────────────────────────────────────────────
// Each node type has a natural unique key.

CREATE CONSTRAINT apex_name        IF NOT EXISTS FOR (a:Apex)        REQUIRE a.name IS UNIQUE;
CREATE CONSTRAINT subdomain_name   IF NOT EXISTS FOR (s:Subdomain)   REQUIRE s.name IS UNIQUE;
CREATE CONSTRAINT host_ip          IF NOT EXISTS FOR (h:Host)        REQUIRE h.ip IS UNIQUE;
CREATE CONSTRAINT port_composite   IF NOT EXISTS FOR (p:Port)        REQUIRE (p.host_ip, p.number, p.proto) IS UNIQUE;
CREATE CONSTRAINT service_id       IF NOT EXISTS FOR (s:Service)     REQUIRE s.id IS UNIQUE;
CREATE CONSTRAINT url_full         IF NOT EXISTS FOR (u:URL)         REQUIRE u.full IS UNIQUE;
CREATE CONSTRAINT cert_sha256      IF NOT EXISTS FOR (c:Certificate) REQUIRE c.sha256 IS UNIQUE;
CREATE CONSTRAINT asn_number       IF NOT EXISTS FOR (a:ASN)         REQUIRE a.number IS UNIQUE;
CREATE CONSTRAINT finding_id       IF NOT EXISTS FOR (f:Finding)     REQUIRE f.id IS UNIQUE;
CREATE CONSTRAINT stage_id         IF NOT EXISTS FOR (s:Stage)       REQUIRE s.id IS UNIQUE;
CREATE CONSTRAINT scan_id          IF NOT EXISTS FOR (s:Scan)        REQUIRE s.id IS UNIQUE;
CREATE CONSTRAINT email_addr       IF NOT EXISTS FOR (e:Email)       REQUIRE e.address IS UNIQUE;
CREATE CONSTRAINT repo_url         IF NOT EXISTS FOR (r:Repo)        REQUIRE r.url IS UNIQUE;
CREATE CONSTRAINT bucket_name      IF NOT EXISTS FOR (b:Bucket)      REQUIRE b.name IS UNIQUE;
CREATE CONSTRAINT param_id         IF NOT EXISTS FOR (p:Parameter)   REQUIRE p.id IS UNIQUE;

// ── Performance indexes ───────────────────────────────────────────────────

// Report queries filter by severity and validation status.
CREATE INDEX finding_severity  IF NOT EXISTS FOR (f:Finding)   ON (f.severity);
CREATE INDEX finding_validated IF NOT EXISTS FOR (f:Finding)   ON (f.validated);

// Subdomain lookups by apex (for hierarchical report grouping).
CREATE INDEX subdomain_apex    IF NOT EXISTS FOR (s:Subdomain) ON (s.apex);

// URL lookups by host and port (for per-host URL tables).
CREATE INDEX url_host_port     IF NOT EXISTS FOR (u:URL)       ON (u.host, u.port);

// Temporal queries for diff and "new since" reports.
CREATE INDEX first_seen_sub    IF NOT EXISTS FOR (s:Subdomain) ON (s.first_seen);
CREATE INDEX first_seen_host   IF NOT EXISTS FOR (h:Host)      ON (h.first_seen);
CREATE INDEX first_seen_url    IF NOT EXISTS FOR (u:URL)       ON (u.first_seen);

// Scan-scoped queries (all nodes carry scan_id for session isolation).
CREATE INDEX scan_subdomain    IF NOT EXISTS FOR (s:Subdomain) ON (s.scan_id);
CREATE INDEX scan_host         IF NOT EXISTS FOR (h:Host)      ON (h.scan_id);
CREATE INDEX scan_finding      IF NOT EXISTS FOR (f:Finding)   ON (f.scan_id);

// Stage completion tracking (for pipeline coverage queries).
CREATE INDEX stage_completed   IF NOT EXISTS FOR (s:Stage)     ON (s.scan_id, s.id);
