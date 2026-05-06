// Package assetgraph is the Neo4j-backed attack surface graph store.
//
// It holds every node and relationship from pipeline stages, including
// cyclical back-edges (cert SANs -> subdomains, PTR -> subdomains, etc.).
// Operational data (iterations, tool runs, LLM calls, events, costs)
// stays in the main SQLite store.
//
// This package is separate from the EntityStore interface used by the
// agent loop. EntityStore serves generic entity CRUD; assetgraph serves
// the domain-specific ASM graph model optimized for hierarchical reports
// and pipeline coverage tracking.
package assetgraph

import "time"

// ── Node labels ───────────────────────────────────────────────────────────

const (
	LabelApex        = "Apex"
	LabelSubdomain   = "Subdomain"
	LabelHost        = "Host"        // An IP address with resolved context
	LabelPort        = "Port"        // Open port on a host
	LabelService     = "Service"     // Software running on a port
	LabelURL         = "URL"         // Discovered URL path
	LabelParameter   = "Parameter"   // URL parameter
	LabelCertificate = "Certificate" // TLS certificate
	LabelASN         = "ASN"         // Autonomous system number
	LabelEmail       = "Email"       // Discovered email address
	LabelRepo        = "Repo"        // Code repository
	LabelBucket      = "Bucket"      // Cloud storage bucket
	LabelFinding     = "Finding"     // Security finding / vulnerability
	LabelStage       = "Stage"       // Pipeline stage node (for tracking)
	LabelScan        = "Scan"        // Scan session node
)

// ── Relationship types ────────────────────────────────────────────────────

const (
	// Forward edges (following the pipeline DAG)
	RelHasSubdomain = "HAS_SUBDOMAIN" // Apex -> Subdomain
	RelResolvesTo   = "RESOLVES_TO"   // Subdomain -> Host
	RelCNAME        = "CNAME"         // Subdomain -> Subdomain
	RelExposes      = "EXPOSES"       // Host -> Port
	RelRuns         = "RUNS"          // Port -> Service
	RelServes       = "SERVES"        // Service -> URL
	RelHasParameter = "HAS_PARAMETER" // URL -> Parameter
	RelPresents     = "PRESENTS"      // Host -> Certificate
	RelInASN        = "IN_ASN"        // Host -> ASN
	RelOwnsEmail    = "OWNS_EMAIL"    // Apex -> Email
	RelHasRepo      = "HAS_REPO"      // Apex -> Repo
	RelHasBucket    = "HAS_BUCKET"    // Apex -> Bucket
	RelHasFinding   = "HAS_FINDING"   // Host|Service|URL -> Finding
	RelDiscoveredBy = "DISCOVERED_BY" // Node -> Scan (provenance)
	RelObservedIn   = "OBSERVED_IN"   // Node -> Stage

	// Cyclical back-edges — map to pipeline.yaml `cycles:` block
	RelSANRevealed  = "SAN_REVEALED"  // Certificate -> Subdomain
	RelPTRRevealed  = "PTR_REVEALED"  // Host -> Subdomain
	RelJSReferenced = "JS_REFERENCED" // URL -> Subdomain
	RelSMBRevealed  = "SMB_REVEALED"  // Service -> Subdomain
	RelRedirectTo   = "REDIRECT_TO"   // URL -> URL
	RelSSRFRevealed = "SSRF_REVEALED" // Finding -> Subdomain
	RelKeyUnlocks   = "KEY_UNLOCKS"   // Finding -> Apex
)

// ── Upsert structs (parser output) ───────────────────────────────────────

// NodeUpsert is the unit of work for creating/updating a graph node.
// Parsers emit these after processing tool output.
type NodeUpsert struct {
	Label      string                 // Neo4j node label (e.g. LabelSubdomain)
	Key        string                 // Unique property name for MERGE (e.g. "name", "ip", "full")
	KeyValue   string                 // Value of the unique property
	Properties map[string]interface{} // Additional properties to set/merge
	Stage      string                 // Pipeline stage that produced this (e.g. "subdomain", "web_recon")
	ScanID     string                 // Session/scan identifier
}

// RelUpsert is the unit of work for creating/updating a relationship.
type RelUpsert struct {
	FromLabel string // Source node label
	FromKey   string // Source node unique property name
	FromValue string // Source node unique property value
	ToLabel   string // Target node label
	ToKey     string // Target node unique property name
	ToValue   string // Target node unique property value
	Type      string // Relationship type (e.g. RelResolvesTo)
	Props     map[string]interface{}
}

// ── Report query result types ─────────────────────────────────────────────

// HostSubtree is the complete data needed to render one per-host report block.
// Returned by GetHostSubtree() — the "money query" for the report.
type HostSubtree struct {
	Subdomain     string
	IP            string
	Hostnames     []string
	FirstSeen     time.Time
	LastSeen      time.Time
	Tags          []string
	OSFingerprint string

	// DNS
	CNAMEChain   []string // ordered CNAME chain targets
	AlsoResolves []string // other subdomains that resolve to same IP

	// Network
	ASNNumber int
	ASNOrg    string

	// TLS
	Certificate *CertInfo

	// Ports & services
	Ports []PortInfo

	// URLs discovered on this host
	URLs []URLInfo

	// Findings attached to this host, its services, or its URLs
	Findings []FindingInfo
}

// CertInfo holds TLS certificate metadata.
type CertInfo struct {
	SHA256    string
	CN        string
	SANs      []string
	Issuer    string
	NotBefore time.Time
	NotAfter  time.Time
}

// PortInfo holds data for one open port.
type PortInfo struct {
	Number      int
	Protocol    string // tcp, udp
	ServiceName string
	Product     string
	Version     string
	Banner      string
	ExtraInfo   string
}

// URLInfo holds data for one discovered URL.
type URLInfo struct {
	Path          string
	Full          string
	Port          int
	StatusCode    int
	Title         string
	DetectedTech  []string
	Headers       map[string]string // raw response headers
	UniqueHeaders bool              // differs from host baseline
	UniqueDetails []string          // which headers are unique
}

// FindingInfo holds a security finding for the report.
type FindingInfo struct {
	ID         string
	Severity   string // critical, high, medium, low, info
	Title      string
	AttachedTo string // node value this is attached to (host IP, URL path, service)
	Validated  bool
	Details    string
	ScanID     string // session scope; required for scan-scoped queries to find this node
}

// ── Pipeline coverage types ──────────────────────────────────────────────

// StageCoverage tracks how much of a pipeline stage has been executed.
type StageCoverage struct {
	StageID         string
	TotalAssets     int
	Completed       int
	CoveragePercent float64
}

// ScanDiff compares two scan sessions to identify new/changed/removed assets.
type ScanDiff struct {
	NewNodes     []NodeRef
	RemovedNodes []NodeRef
	ChangedNodes []NodeRef
}

// NodeRef is a lightweight reference to a graph node.
type NodeRef struct {
	Label string
	Key   string
	Value string
}
