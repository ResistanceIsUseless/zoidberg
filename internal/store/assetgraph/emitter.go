// Package assetgraph — emitter.go defines the GraphEmitter interface and
// registry for per-tool graph emission. Each emitter converts raw tool
// output directly into typed NodeUpsert + RelUpsert + CyclicalTrigger
// operations, producing a richer graph than the generic mapper.
//
// When a tool-specific emitter is registered, the writer uses it instead
// of falling back to MapFindings(). This gives per-tool parsers full
// control over:
//   - Which nodes and relationships to create
//   - Which pipeline stage to assign
//   - Which cyclical back-edges to trigger (e.g. SAN → subdomain)
//   - Metadata enrichment (unique headers, tech detection, etc.)
package assetgraph

import (
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

// ── Interface ─────────────────────────────────────────────────────────────

// GraphEmitter converts raw tool output into graph upserts. One emitter per
// tool. The emitter receives the raw bytes from tool stdout and a context
// struct with session metadata.
type GraphEmitter interface {
	// Name returns the tool name this emitter handles (must match manifest name).
	Name() string

	// Emit processes raw tool output and returns graph operations.
	Emit(raw []byte, ctx EmitContext) (*EmitResult, error)
}

// EmitContext provides session metadata to emitters.
type EmitContext struct {
	ScanID        string // Session/scan identifier
	SessionTarget string // Root target (e.g. "campuscloud.io")
	SourceTool    string // Tool that produced the output
}

// EmitResult holds all graph operations produced by an emitter.
type EmitResult struct {
	Nodes            []NodeUpsert
	Rels             []RelUpsert
	CyclicalTriggers []CyclicalTrigger
}

// CyclicalTrigger signals that a back-edge was detected and a prior
// pipeline stage should be re-queued with new assets.
type CyclicalTrigger struct {
	FromStage string   // Stage that detected the trigger (e.g. "tls")
	ToStage   string   // Stage to re-queue (e.g. "subdomain")
	Trigger   string   // Trigger type (e.g. "new_san_hostname")
	Assets    []string // New asset values discovered (e.g. ["sub1.example.com", "sub2.example.com"])
}

// Append merges another EmitResult into this one.
func (r *EmitResult) Append(other *EmitResult) {
	if other == nil {
		return
	}
	r.Nodes = append(r.Nodes, other.Nodes...)
	r.Rels = append(r.Rels, other.Rels...)
	r.CyclicalTriggers = append(r.CyclicalTriggers, other.CyclicalTriggers...)
}

// IsEmpty returns true if no graph operations were produced.
func (r *EmitResult) IsEmpty() bool {
	return len(r.Nodes) == 0 && len(r.Rels) == 0
}

// ── Registry ──────────────────────────────────────────────────────────────

// EmitterRegistry holds all registered per-tool emitters.
type EmitterRegistry struct {
	mu       sync.RWMutex
	emitters map[string]GraphEmitter
}

// NewEmitterRegistry creates an empty registry.
func NewEmitterRegistry() *EmitterRegistry {
	return &EmitterRegistry{
		emitters: make(map[string]GraphEmitter),
	}
}

// Register adds an emitter to the registry. Panics if the name is already
// registered (indicates a bug — each tool should have exactly one emitter).
func (r *EmitterRegistry) Register(e GraphEmitter) {
	r.mu.Lock()
	defer r.mu.Unlock()
	name := e.Name()
	if _, exists := r.emitters[name]; exists {
		panic(fmt.Sprintf("emitter already registered for tool %q", name))
	}
	r.emitters[name] = e
}

// Get returns the emitter for a tool, or nil if none is registered.
func (r *EmitterRegistry) Get(toolName string) GraphEmitter {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.emitters[toolName]
}

// Has returns true if an emitter is registered for the given tool.
func (r *EmitterRegistry) Has(toolName string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	_, ok := r.emitters[toolName]
	return ok
}

// Names returns all registered emitter tool names.
func (r *EmitterRegistry) Names() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	names := make([]string, 0, len(r.emitters))
	for name := range r.emitters {
		names = append(names, name)
	}
	return names
}

// ── Default registry with all built-in emitters ───────────────────────────

// DefaultRegistry returns a registry populated with all built-in emitters.
func DefaultRegistry() *EmitterRegistry {
	r := NewEmitterRegistry()
	r.Register(&SubfinderEmitter{})
	r.Register(&DnsxEmitter{})
	r.Register(&NaabuEmitter{})
	r.Register(&NmapEmitter{})
	r.Register(&HttpxEmitter{})
	r.Register(&NucleiEmitter{})
	r.Register(&TrufflehogEmitter{})
	r.Register(&KatanaEmitter{})
	r.Register(&WaybackurlsEmitter{})
	r.Register(&FfufEmitter{})
	r.Register(&TlsxEmitter{})
	r.Register(&GowitnessEmitter{})
	r.Register(&ArjunEmitter{})
	return r
}

// ── Shared helpers for emitters ───────────────────────────────────────────

// emitParseJSONL splits raw bytes into JSONL records and parses each one.
func emitParseJSONL(raw []byte) []map[string]interface{} {
	var records []map[string]interface{}
	for _, line := range splitRawLines(raw) {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var obj map[string]interface{}
		if err := json.Unmarshal([]byte(line), &obj); err != nil {
			continue
		}
		records = append(records, obj)
	}
	return records
}

// emitParseJSON parses raw bytes as a single JSON object or array.
func emitParseJSON(raw []byte) []map[string]interface{} {
	raw = []byte(strings.TrimSpace(string(raw)))
	if len(raw) == 0 {
		return nil
	}

	// Try array first.
	if raw[0] == '[' {
		var arr []map[string]interface{}
		if err := json.Unmarshal(raw, &arr); err == nil {
			return arr
		}
		// Try array of arbitrary items.
		var rawArr []json.RawMessage
		if err := json.Unmarshal(raw, &rawArr); err == nil {
			var records []map[string]interface{}
			for _, item := range rawArr {
				var obj map[string]interface{}
				if err := json.Unmarshal(item, &obj); err == nil {
					records = append(records, obj)
				}
			}
			return records
		}
	}

	// Try single object.
	var obj map[string]interface{}
	if err := json.Unmarshal(raw, &obj); err == nil {
		return []map[string]interface{}{obj}
	}

	return nil
}

// emitParseLines splits raw bytes into non-empty lines (plain text format).
func emitParseLines(raw []byte) []string {
	var lines []string
	for _, line := range splitRawLines(raw) {
		line = strings.TrimSpace(line)
		if line != "" {
			lines = append(lines, line)
		}
	}
	return lines
}

// splitRawLines splits bytes on newlines.
func splitRawLines(raw []byte) []string {
	return strings.Split(string(raw), "\n")
}

// emitGetStr extracts a string value from a JSON object at a dot-path.
func emitGetStr(obj map[string]interface{}, path string) string {
	result := emitNavigatePath(obj, path)
	if result == nil {
		return ""
	}
	switch v := result.(type) {
	case string:
		return v
	case float64:
		return fmt.Sprintf("%v", v)
	case bool:
		return fmt.Sprintf("%v", v)
	default:
		return fmt.Sprintf("%v", v)
	}
}

// emitGetInt extracts an int value from a JSON object.
func emitGetInt(obj map[string]interface{}, path string) (int, bool) {
	result := emitNavigatePath(obj, path)
	if result == nil {
		return 0, false
	}
	switch v := result.(type) {
	case float64:
		return int(v), true
	case string:
		n, err := strconv.Atoi(v)
		if err != nil {
			return 0, false
		}
		return n, true
	default:
		return 0, false
	}
}

// emitGetStrSlice extracts a string slice from a JSON array field.
func emitGetStrSlice(obj map[string]interface{}, path string) []string {
	result := emitNavigatePath(obj, path)
	if result == nil {
		return nil
	}
	arr, ok := result.([]interface{})
	if !ok {
		return nil
	}
	var out []string
	for _, item := range arr {
		if s, ok := item.(string); ok && s != "" {
			out = append(out, s)
		}
	}
	return out
}

// emitExtractApex wraps extractApex for emitter use.
func emitExtractApex(hostname, target string) string {
	return extractApex(hostname, target)
}

// emitIsIP returns true if the string is a valid IP address.
func emitIsIP(s string) bool {
	return net.ParseIP(s) != nil
}

// emitSubdomainNodes creates Subdomain + Apex nodes + HAS_SUBDOMAIN relationship.
func emitSubdomainNodes(name, tool, scanID, target string) ([]NodeUpsert, []RelUpsert) {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	if name == "" {
		return nil, nil
	}

	nodes := []NodeUpsert{{
		Label:    LabelSubdomain,
		Key:      "name",
		KeyValue: name,
		Properties: map[string]interface{}{
			"source": tool,
		},
		Stage:  "subdomain",
		ScanID: scanID,
	}}

	var rels []RelUpsert
	apex := emitExtractApex(name, target)
	if apex != "" {
		nodes = append(nodes, NodeUpsert{
			Label: LabelApex, Key: "name", KeyValue: apex,
			Stage: "seed", ScanID: scanID,
		})
		rels = append(rels, RelUpsert{
			FromLabel: LabelApex, FromKey: "name", FromValue: apex,
			ToLabel: LabelSubdomain, ToKey: "name", ToValue: name,
			Type: RelHasSubdomain,
		})
	}

	return nodes, rels
}

// emitHostNode creates a Host node from an IP.
func emitHostNode(ip, tool, stage, scanID string) NodeUpsert {
	return NodeUpsert{
		Label: LabelHost, Key: "ip", KeyValue: ip,
		Properties: map[string]interface{}{"source": tool},
		Stage:      stage, ScanID: scanID,
	}
}

// emitPortNode creates a Port node and EXPOSES relationship to a host.
func emitPortNode(hostIP string, portNum int, proto, tool, stage, scanID string) (NodeUpsert, RelUpsert) {
	portID := fmt.Sprintf("%s:%d:%s", hostIP, portNum, proto)
	node := NodeUpsert{
		Label: LabelPort, Key: "id", KeyValue: portID,
		Properties: map[string]interface{}{
			"number": portNum, "protocol": proto, "host_ip": hostIP, "source": tool,
		},
		Stage: stage, ScanID: scanID,
	}
	rel := RelUpsert{
		FromLabel: LabelHost, FromKey: "ip", FromValue: hostIP,
		ToLabel: LabelPort, ToKey: "id", ToValue: portID,
		Type: RelExposes,
	}
	return node, rel
}

// emitURLNode creates a URL node with standard properties.
func emitURLNode(rawURL, tool, stage, scanID string, extraProps map[string]interface{}) NodeUpsert {
	u, err := url.Parse(rawURL)
	props := map[string]interface{}{
		"source": tool,
	}
	if err == nil {
		props["path"] = u.Path
		props["scheme"] = strings.ToLower(u.Scheme)
	}
	for k, v := range extraProps {
		props[k] = v
	}
	return NodeUpsert{
		Label: LabelURL, Key: "full", KeyValue: rawURL,
		Properties: props,
		Stage:      stage, ScanID: scanID,
	}
}

// emitURLHostChain creates nodes/rels connecting a URL to its host hierarchy.
// Returns nodes for Subdomain/Apex (if hostname) or Host/Port/Service (if IP).
func emitURLHostChain(rawURL, tool, stage, scanID, target string) ([]NodeUpsert, []RelUpsert) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return nil, nil
	}

	host := u.Hostname()
	scheme := strings.ToLower(u.Scheme)
	port := u.Port()

	var portNum int
	if port != "" {
		portNum, _ = strconv.Atoi(port)
	} else if scheme == "https" {
		portNum = 443
	} else if scheme == "http" {
		portNum = 80
	}

	var nodes []NodeUpsert
	var rels []RelUpsert

	if !emitIsIP(host) {
		hostname := strings.TrimSuffix(strings.ToLower(host), ".")
		subNodes, subRels := emitSubdomainNodes(hostname, tool, scanID, target)
		nodes = append(nodes, subNodes...)
		rels = append(rels, subRels...)
	} else if portNum > 0 {
		// IP-based URL: Host -> Port -> Service -> URL
		proto := "tcp"
		svcName := scheme
		portID := fmt.Sprintf("%s:%d:%s", host, portNum, proto)
		svcID := fmt.Sprintf("%s:%d:%s", host, portNum, svcName)

		nodes = append(nodes, emitHostNode(host, tool, stage, scanID))
		portNode, portRel := emitPortNode(host, portNum, proto, tool, stage, scanID)
		nodes = append(nodes, portNode)
		rels = append(rels, portRel)
		nodes = append(nodes, NodeUpsert{
			Label: LabelService, Key: "id", KeyValue: svcID,
			Properties: map[string]interface{}{
				"name": svcName, "host_ip": host, "port": portNum,
			},
			Stage: stage, ScanID: scanID,
		})
		rels = append(rels, RelUpsert{
			FromLabel: LabelPort, FromKey: "id", FromValue: portID,
			ToLabel: LabelService, ToKey: "id", ToValue: svcID,
			Type: RelRuns,
		})
		rels = append(rels, RelUpsert{
			FromLabel: LabelService, FromKey: "id", FromValue: svcID,
			ToLabel: LabelURL, ToKey: "full", ToValue: rawURL,
			Type: RelServes,
		})
	}

	return nodes, rels
}

// emitFindingNode creates a Finding node.
func emitFindingNode(id, severity, tool, stage, scanID string, props map[string]interface{}) NodeUpsert {
	if props == nil {
		props = map[string]interface{}{}
	}
	props["source"] = tool
	if severity != "" {
		props["severity"] = severity
	}
	return NodeUpsert{
		Label: LabelFinding, Key: "id", KeyValue: id,
		Properties: props,
		Stage:      stage, ScanID: scanID,
	}
}

// emitLimitValue guards against oversized values.
func emitLimitValue(value string) bool {
	return len(value) <= maxValueLen
}

// emitDedup removes duplicate nodes (by label+key+keyValue) and rels (by type+from+to).
func emitDedup(result *EmitResult) {
	if result == nil {
		return
	}
	// Dedup nodes
	seenNodes := make(map[string]bool)
	var uniqNodes []NodeUpsert
	for _, n := range result.Nodes {
		key := n.Label + ":" + n.Key + ":" + n.KeyValue
		if seenNodes[key] {
			continue
		}
		seenNodes[key] = true
		uniqNodes = append(uniqNodes, n)
	}
	result.Nodes = uniqNodes

	// Dedup rels
	seenRels := make(map[string]bool)
	var uniqRels []RelUpsert
	for _, r := range result.Rels {
		key := r.Type + ":" + r.FromLabel + ":" + r.FromValue + ":" + r.ToLabel + ":" + r.ToValue
		if seenRels[key] {
			continue
		}
		seenRels[key] = true
		uniqRels = append(uniqRels, r)
	}
	result.Rels = uniqRels
}

// ── Emitter: subfinder ────────────────────────────────────────────────────

type SubfinderEmitter struct{}

func (e *SubfinderEmitter) Name() string { return "subfinder" }

func (e *SubfinderEmitter) Emit(raw []byte, ctx EmitContext) (*EmitResult, error) {
	result := &EmitResult{}
	records := emitParseJSONL(raw)

	for _, rec := range records {
		host := emitGetStr(rec, ".host")
		if host == "" {
			continue
		}
		if !emitLimitValue(host) {
			continue
		}

		nodes, rels := emitSubdomainNodes(host, ctx.SourceTool, ctx.ScanID, ctx.SessionTarget)
		result.Nodes = append(result.Nodes, nodes...)
		result.Rels = append(result.Rels, rels...)
	}

	emitDedup(result)
	return result, nil
}

// ── Emitter: dnsx ─────────────────────────────────────────────────────────

type DnsxEmitter struct{}

func (e *DnsxEmitter) Name() string { return "dnsx" }

func (e *DnsxEmitter) Emit(raw []byte, ctx EmitContext) (*EmitResult, error) {
	result := &EmitResult{}
	records := emitParseJSONL(raw)
	tool := ctx.SourceTool

	for _, rec := range records {
		host := emitGetStr(rec, ".host")
		if host == "" {
			continue
		}
		host = strings.TrimSuffix(strings.ToLower(host), ".")

		// Subdomain node
		nodes, rels := emitSubdomainNodes(host, tool, ctx.ScanID, ctx.SessionTarget)
		result.Nodes = append(result.Nodes, nodes...)
		result.Rels = append(result.Rels, rels...)

		// A records → Host nodes + RESOLVES_TO
		aRecords := emitGetStrSlice(rec, ".a")
		for _, ip := range aRecords {
			if net.ParseIP(ip) == nil {
				continue
			}
			result.Nodes = append(result.Nodes, emitHostNode(ip, tool, "ip_host", ctx.ScanID))
			result.Rels = append(result.Rels, RelUpsert{
				FromLabel: LabelSubdomain, FromKey: "name", FromValue: host,
				ToLabel: LabelHost, ToKey: "ip", ToValue: ip,
				Type: RelResolvesTo,
			})
		}

		// AAAA records
		aaaaRecords := emitGetStrSlice(rec, ".aaaa")
		for _, ip := range aaaaRecords {
			if net.ParseIP(ip) == nil {
				continue
			}
			result.Nodes = append(result.Nodes, emitHostNode(ip, tool, "ip_host", ctx.ScanID))
			result.Rels = append(result.Rels, RelUpsert{
				FromLabel: LabelSubdomain, FromKey: "name", FromValue: host,
				ToLabel: LabelHost, ToKey: "ip", ToValue: ip,
				Type: RelResolvesTo,
			})
		}

		// CNAME records
		cnameRecords := emitGetStrSlice(rec, ".cname")
		for _, cname := range cnameRecords {
			cname = strings.TrimSuffix(strings.ToLower(cname), ".")
			if cname == "" {
				continue
			}
			cnameNodes, cnameRels := emitSubdomainNodes(cname, tool, ctx.ScanID, ctx.SessionTarget)
			result.Nodes = append(result.Nodes, cnameNodes...)
			result.Rels = append(result.Rels, cnameRels...)
			result.Rels = append(result.Rels, RelUpsert{
				FromLabel: LabelSubdomain, FromKey: "name", FromValue: host,
				ToLabel: LabelSubdomain, ToKey: "name", ToValue: cname,
				Type: RelCNAME,
			})
		}

		// PTR records → cyclical trigger
		ptrRecords := emitGetStrSlice(rec, ".ptr")
		for _, ptr := range ptrRecords {
			ptr = strings.TrimSuffix(strings.ToLower(ptr), ".")
			if ptr == "" {
				continue
			}
			ptrNodes, ptrRels := emitSubdomainNodes(ptr, tool, ctx.ScanID, ctx.SessionTarget)
			result.Nodes = append(result.Nodes, ptrNodes...)
			result.Rels = append(result.Rels, ptrRels...)

			// Cyclical trigger: PTR revealed new hostname
			result.CyclicalTriggers = append(result.CyclicalTriggers, CyclicalTrigger{
				FromStage: "ip_host",
				ToStage:   "subdomain",
				Trigger:   "new_ptr_record",
				Assets:    []string{ptr},
			})
		}

		// MX records
		mxRecords := emitGetStrSlice(rec, ".mx")
		for _, mx := range mxRecords {
			mx = strings.TrimSuffix(strings.ToLower(mx), ".")
			if mx == "" {
				continue
			}
			result.Nodes = append(result.Nodes, NodeUpsert{
				Label: LabelSubdomain, Key: "name", KeyValue: mx,
				Properties: map[string]interface{}{"source": tool, "mx_target": true},
				Stage:      "subdomain", ScanID: ctx.ScanID,
			})
		}

		// NS records
		nsRecords := emitGetStrSlice(rec, ".ns")
		for _, ns := range nsRecords {
			ns = strings.TrimSuffix(strings.ToLower(ns), ".")
			if ns == "" {
				continue
			}
			result.Nodes = append(result.Nodes, NodeUpsert{
				Label: LabelSubdomain, Key: "name", KeyValue: ns,
				Properties: map[string]interface{}{"source": tool, "ns_target": true},
				Stage:      "subdomain", ScanID: ctx.ScanID,
			})
		}
	}

	emitDedup(result)
	return result, nil
}

// ── Emitter: naabu ────────────────────────────────────────────────────────

type NaabuEmitter struct{}

func (e *NaabuEmitter) Name() string { return "naabu" }

func (e *NaabuEmitter) Emit(raw []byte, ctx EmitContext) (*EmitResult, error) {
	result := &EmitResult{}
	records := emitParseJSONL(raw)
	tool := ctx.SourceTool

	for _, rec := range records {
		ip := emitGetStr(rec, ".ip")
		if ip == "" {
			ip = emitGetStr(rec, ".host")
		}
		if ip == "" || net.ParseIP(ip) == nil {
			continue
		}

		portNum, ok := emitGetInt(rec, ".port")
		if !ok || portNum < 1 || portNum > 65535 {
			continue
		}

		proto := "tcp"
		if p := emitGetStr(rec, ".protocol"); p != "" {
			proto = strings.ToLower(p)
		}

		result.Nodes = append(result.Nodes, emitHostNode(ip, tool, "ip_host", ctx.ScanID))
		portNode, portRel := emitPortNode(ip, portNum, proto, tool, "ip_host", ctx.ScanID)
		result.Nodes = append(result.Nodes, portNode)
		result.Rels = append(result.Rels, portRel)
	}

	emitDedup(result)
	return result, nil
}

// ── Emitter: nmap ─────────────────────────────────────────────────────────

type NmapEmitter struct{}

func (e *NmapEmitter) Name() string { return "nmap" }

func (e *NmapEmitter) Emit(raw []byte, ctx EmitContext) (*EmitResult, error) {
	result := &EmitResult{}
	tool := ctx.SourceTool

	// nmap output is not JSON — parse with regex like the existing YAML manifest does.
	text := string(raw)

	// Extract host+port combos: "Discovered open port 443/tcp on 10.0.0.1"
	// Also handles "PORT   STATE SERVICE VERSION" table format.
	portRe := strings.NewReader(text)
	_ = portRe // suppress unused

	// Regex: "(\d+)/(tcp|udp)\s+open\s+(\S+)"
	portPattern := `(\d+)/(tcp|udp)\s+open\s+(\S*)`
	hostPattern := `Nmap scan report for (?:(\S+) \()?(\d+\.\d+\.\d+\.\d+)\)?`

	var currentHost string
	var currentHostname string

	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)

		// Match host header
		if strings.Contains(line, "Nmap scan report for") {
			matches := regexpFindSubmatch(hostPattern, line)
			if len(matches) > 2 {
				currentHostname = matches[1]
				currentHost = matches[2]
			} else if len(matches) > 1 {
				currentHost = matches[1]
				if net.ParseIP(currentHost) == nil {
					// It's a hostname, not an IP
					currentHostname = currentHost
					currentHost = ""
				}
			}

			if currentHost != "" && net.ParseIP(currentHost) != nil {
				result.Nodes = append(result.Nodes, emitHostNode(currentHost, tool, "ip_host", ctx.ScanID))
			}
			if currentHostname != "" {
				nodes, rels := emitSubdomainNodes(currentHostname, tool, ctx.ScanID, ctx.SessionTarget)
				result.Nodes = append(result.Nodes, nodes...)
				result.Rels = append(result.Rels, rels...)

				if currentHost != "" {
					result.Rels = append(result.Rels, RelUpsert{
						FromLabel: LabelSubdomain, FromKey: "name", FromValue: strings.ToLower(currentHostname),
						ToLabel: LabelHost, ToKey: "ip", ToValue: currentHost,
						Type: RelResolvesTo,
					})
				}
			}
			continue
		}

		// Match port lines
		if currentHost != "" {
			matches := regexpFindSubmatch(portPattern, line)
			if len(matches) >= 4 {
				portNum, _ := strconv.Atoi(matches[1])
				proto := strings.ToLower(matches[2])
				svcName := matches[3]

				if portNum >= 1 && portNum <= 65535 {
					portNode, portRel := emitPortNode(currentHost, portNum, proto, tool, "ip_host", ctx.ScanID)
					result.Nodes = append(result.Nodes, portNode)
					result.Rels = append(result.Rels, portRel)

					if svcName != "" {
						svcID := fmt.Sprintf("%s:%d:%s", currentHost, portNum, svcName)
						portID := fmt.Sprintf("%s:%d:%s", currentHost, portNum, proto)
						result.Nodes = append(result.Nodes, NodeUpsert{
							Label: LabelService, Key: "id", KeyValue: svcID,
							Properties: map[string]interface{}{
								"name": svcName, "host_ip": currentHost, "port": portNum, "source": tool,
							},
							Stage: "service", ScanID: ctx.ScanID,
						})
						result.Rels = append(result.Rels, RelUpsert{
							FromLabel: LabelPort, FromKey: "id", FromValue: portID,
							ToLabel: LabelService, ToKey: "id", ToValue: svcID,
							Type: RelRuns,
						})
					}
				}
			}
		}
	}

	emitDedup(result)
	return result, nil
}

// regexpFindSubmatch is a helper that compiles and finds submatches.
func regexpFindSubmatch(pattern, text string) []string {
	re, err := emitCachedCompile(pattern)
	if err != nil {
		return nil
	}
	return re.FindStringSubmatch(text)
}

// ── Emitter: httpx ────────────────────────────────────────────────────────

type HttpxEmitter struct{}

func (e *HttpxEmitter) Name() string { return "httpx" }

func (e *HttpxEmitter) Emit(raw []byte, ctx EmitContext) (*EmitResult, error) {
	result := &EmitResult{}
	records := emitParseJSONL(raw)
	tool := ctx.SourceTool

	// Collect all URL data for unique header computation.
	var allURLs []urlData

	for _, rec := range records {
		rawURL := emitGetStr(rec, ".url")
		if rawURL == "" {
			continue
		}
		if !emitLimitValue(rawURL) {
			continue
		}

		// Build URL node properties from httpx metadata.
		props := map[string]interface{}{}
		if sc, ok := emitGetInt(rec, ".status_code"); ok {
			props["status_code"] = sc
		}
		if title := emitGetStr(rec, ".title"); title != "" {
			props["title"] = title
		}
		if ws := emitGetStr(rec, ".webserver"); ws != "" {
			props["webserver"] = ws
		}
		if ct := emitGetStr(rec, ".content_type"); ct != "" {
			props["content_type"] = ct
		}
		if cl, ok := emitGetInt(rec, ".content_length"); ok {
			props["content_length"] = cl
		}

		// Technology detection
		techs := emitGetStrSlice(rec, ".tech")
		if len(techs) > 0 {
			props["detected_tech"] = strings.Join(techs, ",")
		}

		result.Nodes = append(result.Nodes, emitURLNode(rawURL, tool, "web_recon", ctx.ScanID, props))

		// Build host chain (Subdomain/Apex or Host/Port/Service)
		chainNodes, chainRels := emitURLHostChain(rawURL, tool, "web_recon", ctx.ScanID, ctx.SessionTarget)
		result.Nodes = append(result.Nodes, chainNodes...)
		result.Rels = append(result.Rels, chainRels...)

		// Resolved IPs
		ips := emitGetStrSlice(rec, ".a")
		u, _ := url.Parse(rawURL)
		hostname := ""
		if u != nil {
			hostname = u.Hostname()
		}
		for _, ip := range ips {
			if net.ParseIP(ip) == nil {
				continue
			}
			result.Nodes = append(result.Nodes, emitHostNode(ip, tool, "ip_host", ctx.ScanID))
			if hostname != "" && !emitIsIP(hostname) {
				result.Rels = append(result.Rels, RelUpsert{
					FromLabel: LabelSubdomain, FromKey: "name",
					FromValue: strings.TrimSuffix(strings.ToLower(hostname), "."),
					ToLabel:   LabelHost, ToKey: "ip", ToValue: ip,
					Type: RelResolvesTo,
				})
			}
		}

		// Collect headers for unique-header computation.
		headerObj := emitNavigatePath(rec, ".header")
		if headerMap, ok := headerObj.(map[string]interface{}); ok {
			headers := make(map[string]string)
			for k, v := range headerMap {
				headers[strings.ToLower(k)] = fmt.Sprintf("%v", v)
			}
			allURLs = append(allURLs, urlData{
				URL:     rawURL,
				Host:    hostname,
				Headers: headers,
			})
		}

		// JS-referenced hosts → cyclical trigger
		if hostname != "" && !emitIsIP(hostname) {
			// Check if any discovered subdomain in JS or redirect chain is new
			// This is handled at the writer level via CyclicalTriggers
		}
	}

	// Compute unique headers across all URLs per host.
	uniqueURLs := computeUniqueHeaders(allURLs)
	for _, u := range uniqueURLs {
		if u.isUnique {
			// Update the URL node with unique_headers flag.
			result.Nodes = append(result.Nodes, NodeUpsert{
				Label: LabelURL, Key: "full", KeyValue: u.url,
				Properties: map[string]interface{}{
					"unique_headers":        true,
					"unique_header_details": strings.Join(u.uniqueDetails, ","),
				},
				Stage: "web_recon", ScanID: ctx.ScanID,
			})
		}
	}

	emitDedup(result)
	return result, nil
}

// urlData holds per-URL header data for unique-header computation.
type urlData struct {
	URL     string
	Host    string
	Headers map[string]string
}

// uniqueHeaderResult is the output of computeUniqueHeaders per URL.
type uniqueHeaderResult struct {
	url           string
	isUnique      bool
	uniqueDetails []string // header names that differ from baseline
}

// computeUniqueHeaders groups URLs by host, finds the baseline (most common
// value per header name), and marks URLs where headers differ from baseline.
// This drives the report format's path-detail block inclusion.
func computeUniqueHeaders(urls []urlData) []uniqueHeaderResult {
	if len(urls) == 0 {
		return nil
	}

	// Group by host
	byHost := make(map[string][]int) // host → indices into urls
	for i, u := range urls {
		byHost[u.Host] = append(byHost[u.Host], i)
	}

	var results []uniqueHeaderResult

	for _, indices := range byHost {
		if len(indices) < 2 {
			// Only one URL for this host — can't compute baseline.
			for _, idx := range indices {
				results = append(results, uniqueHeaderResult{url: urls[idx].URL})
			}
			continue
		}

		// Build baseline: for each header, find the most common value.
		headerCounts := make(map[string]map[string]int) // header → value → count
		for _, idx := range indices {
			for hdr, val := range urls[idx].Headers {
				if headerCounts[hdr] == nil {
					headerCounts[hdr] = make(map[string]int)
				}
				headerCounts[hdr][val]++
			}
		}

		baseline := make(map[string]string) // header → most common value
		for hdr, valCounts := range headerCounts {
			var maxCount int
			var maxVal string
			for val, count := range valCounts {
				if count > maxCount {
					maxCount = count
					maxVal = val
				}
			}
			baseline[hdr] = maxVal
		}

		// Compare each URL's headers against baseline.
		for _, idx := range indices {
			var diffs []string
			for hdr, val := range urls[idx].Headers {
				if baseline[hdr] != val {
					diffs = append(diffs, hdr)
				}
			}
			// Also check for headers in baseline that are missing from this URL.
			for hdr := range baseline {
				if _, ok := urls[idx].Headers[hdr]; !ok {
					diffs = append(diffs, hdr)
				}
			}

			results = append(results, uniqueHeaderResult{
				url:           urls[idx].URL,
				isUnique:      len(diffs) > 0,
				uniqueDetails: diffs,
			})
		}
	}

	return results
}

// ── Emitter: nuclei ───────────────────────────────────────────────────────

type NucleiEmitter struct{}

func (e *NucleiEmitter) Name() string { return "nuclei" }

func (e *NucleiEmitter) Emit(raw []byte, ctx EmitContext) (*EmitResult, error) {
	result := &EmitResult{}
	records := emitParseJSONL(raw)
	tool := ctx.SourceTool

	for _, rec := range records {
		templateID := emitGetStr(rec, ".template-id")
		matchedAt := emitGetStr(rec, ".matched-at")
		severity := strings.ToLower(emitGetStr(rec, ".info.severity"))
		name := emitGetStr(rec, ".info.name")

		if templateID == "" && matchedAt == "" {
			continue
		}

		findingID := fmt.Sprintf("%s:%s:%s", tool, templateID, matchedAt)
		props := map[string]interface{}{
			"template": templateID,
		}
		if name != "" {
			props["title"] = name
		}
		if matchedAt != "" {
			props["matched_at"] = matchedAt
		}

		// Extract additional info
		if desc := emitGetStr(rec, ".info.description"); desc != "" {
			props["details"] = desc
		}
		tags := emitGetStrSlice(rec, ".info.tags")
		if len(tags) > 0 {
			props["tags"] = strings.Join(tags, ",")
		}

		result.Nodes = append(result.Nodes, emitFindingNode(findingID, severity, tool, "web_vuln", ctx.ScanID, props))

		// Attach finding to the matched URL or host
		if matchedAt != "" {
			if strings.HasPrefix(matchedAt, "http") {
				// Ensure the URL node exists
				result.Nodes = append(result.Nodes, emitURLNode(matchedAt, tool, "web_vuln", ctx.ScanID, nil))
				result.Rels = append(result.Rels, RelUpsert{
					FromLabel: LabelURL, FromKey: "full", FromValue: matchedAt,
					ToLabel: LabelFinding, ToKey: "id", ToValue: findingID,
					Type: RelHasFinding,
				})
				// Also build host chain for the matched URL.
				chainNodes, chainRels := emitURLHostChain(matchedAt, tool, "web_vuln", ctx.ScanID, ctx.SessionTarget)
				result.Nodes = append(result.Nodes, chainNodes...)
				result.Rels = append(result.Rels, chainRels...)
			} else if net.ParseIP(matchedAt) != nil {
				result.Nodes = append(result.Nodes, emitHostNode(matchedAt, tool, "web_vuln", ctx.ScanID))
				result.Rels = append(result.Rels, RelUpsert{
					FromLabel: LabelHost, FromKey: "ip", FromValue: matchedAt,
					ToLabel: LabelFinding, ToKey: "id", ToValue: findingID,
					Type: RelHasFinding,
				})
			}
		}

		// Extract IPs from the result.
		if ip := emitGetStr(rec, ".ip"); ip != "" && net.ParseIP(ip) != nil {
			result.Nodes = append(result.Nodes, emitHostNode(ip, tool, "ip_host", ctx.ScanID))
		}

		// Check for redirect/SSRF-revealed hosts → cyclical trigger
		extractedResults := emitGetStrSlice(rec, ".extracted-results")
		for _, extracted := range extractedResults {
			extracted = strings.TrimSpace(extracted)
			if strings.HasPrefix(extracted, "http") {
				if u, err := url.Parse(extracted); err == nil && u.Hostname() != "" {
					host := u.Hostname()
					if !emitIsIP(host) {
						result.CyclicalTriggers = append(result.CyclicalTriggers, CyclicalTrigger{
							FromStage: "web_vuln",
							ToStage:   "subdomain",
							Trigger:   "redirect_or_ssrf_reveals_host",
							Assets:    []string{strings.ToLower(host)},
						})
					}
				}
			}
		}
	}

	emitDedup(result)
	return result, nil
}

// ── Emitter: trufflehog ───────────────────────────────────────────────────

type TrufflehogEmitter struct{}

func (e *TrufflehogEmitter) Name() string { return "trufflehog" }

func (e *TrufflehogEmitter) Emit(raw []byte, ctx EmitContext) (*EmitResult, error) {
	result := &EmitResult{}
	records := emitParseJSONL(raw)
	tool := ctx.SourceTool

	for _, rec := range records {
		detector := emitGetStr(rec, ".DetectorName")
		if detector == "" {
			detector = emitGetStr(rec, ".SourceName")
		}
		rawStr := emitGetStr(rec, ".Raw")
		verified := emitGetStr(rec, ".Verified")

		if rawStr == "" {
			continue
		}

		findingID := fmt.Sprintf("%s:secret:%s", tool, hashShort(rawStr))
		severity := "high"
		if verified == "true" {
			severity = "critical"
		}

		props := map[string]interface{}{
			"category": "credential",
			"detector": detector,
			"verified": verified == "true",
		}

		// Source metadata
		if sourceType := emitGetStr(rec, ".SourceMetadata.Data.Git.repository"); sourceType != "" {
			props["source_repo"] = sourceType
		}
		if file := emitGetStr(rec, ".SourceMetadata.Data.Git.file"); file != "" {
			props["source_file"] = file
		}

		result.Nodes = append(result.Nodes, emitFindingNode(findingID, severity, tool, "cloud_supply_chain", ctx.ScanID, props))
	}

	emitDedup(result)
	return result, nil
}

// ── Emitter: katana ───────────────────────────────────────────────────────

type KatanaEmitter struct{}

func (e *KatanaEmitter) Name() string { return "katana" }

func (e *KatanaEmitter) Emit(raw []byte, ctx EmitContext) (*EmitResult, error) {
	result := &EmitResult{}
	records := emitParseJSONL(raw)
	tool := ctx.SourceTool

	var jsReferencedHosts []string

	for _, rec := range records {
		endpoint := emitGetStr(rec, ".request.endpoint")
		if endpoint == "" {
			endpoint = emitGetStr(rec, ".endpoint")
		}
		if endpoint == "" {
			continue
		}
		if !emitLimitValue(endpoint) {
			continue
		}

		// URL node
		props := map[string]interface{}{}
		if method := emitGetStr(rec, ".request.method"); method != "" {
			props["method"] = method
		}
		if tag := emitGetStr(rec, ".request.tag"); tag != "" {
			props["tag"] = tag
		}
		if source := emitGetStr(rec, ".request.source"); source != "" {
			props["discovery_source"] = source
		}

		result.Nodes = append(result.Nodes, emitURLNode(endpoint, tool, "web_recon", ctx.ScanID, props))

		// Host chain
		chainNodes, chainRels := emitURLHostChain(endpoint, tool, "web_recon", ctx.ScanID, ctx.SessionTarget)
		result.Nodes = append(result.Nodes, chainNodes...)
		result.Rels = append(result.Rels, chainRels...)

		// Check if endpoint references a different host (JS-referenced)
		if u, err := url.Parse(endpoint); err == nil && u.Hostname() != "" {
			host := strings.ToLower(u.Hostname())
			if !emitIsIP(host) {
				jsReferencedHosts = append(jsReferencedHosts, host)
			}
		}
	}

	// Dedup JS-referenced hosts and emit cyclical triggers
	if len(jsReferencedHosts) > 0 {
		seen := make(map[string]bool)
		var unique []string
		for _, h := range jsReferencedHosts {
			if !seen[h] {
				seen[h] = true
				unique = append(unique, h)
			}
		}
		result.CyclicalTriggers = append(result.CyclicalTriggers, CyclicalTrigger{
			FromStage: "web_recon",
			ToStage:   "subdomain",
			Trigger:   "new_host_in_js_or_links",
			Assets:    unique,
		})
	}

	emitDedup(result)
	return result, nil
}

// ── Emitter: waybackurls ──────────────────────────────────────────────────

type WaybackurlsEmitter struct{}

func (e *WaybackurlsEmitter) Name() string { return "waybackurls" }

func (e *WaybackurlsEmitter) Emit(raw []byte, ctx EmitContext) (*EmitResult, error) {
	result := &EmitResult{}
	lines := emitParseLines(raw)
	tool := ctx.SourceTool

	for _, line := range lines {
		if !strings.HasPrefix(line, "http") {
			continue
		}
		if !emitLimitValue(line) {
			continue
		}

		props := map[string]interface{}{}
		// Categorize by file extension
		lower := strings.ToLower(line)
		if strings.HasSuffix(lower, ".js") || strings.Contains(lower, ".js?") {
			props["is_script"] = true
		}

		result.Nodes = append(result.Nodes, emitURLNode(line, tool, "web_recon", ctx.ScanID, props))

		chainNodes, chainRels := emitURLHostChain(line, tool, "web_recon", ctx.ScanID, ctx.SessionTarget)
		result.Nodes = append(result.Nodes, chainNodes...)
		result.Rels = append(result.Rels, chainRels...)
	}

	emitDedup(result)
	return result, nil
}

// ── Emitter: ffuf ─────────────────────────────────────────────────────────

type FfufEmitter struct{}

func (e *FfufEmitter) Name() string { return "ffuf" }

func (e *FfufEmitter) Emit(raw []byte, ctx EmitContext) (*EmitResult, error) {
	result := &EmitResult{}
	tool := ctx.SourceTool

	// ffuf outputs a single JSON object with a "results" array.
	records := emitParseJSON(raw)
	if len(records) == 0 {
		return result, nil
	}

	// Get the results array from the top-level object.
	topLevel := records[0]
	resultsRaw := emitNavigatePath(topLevel, ".results")
	resultsArr, ok := resultsRaw.([]interface{})
	if !ok {
		return result, nil
	}

	for _, item := range resultsArr {
		rec, ok := item.(map[string]interface{})
		if !ok {
			continue
		}

		rawURL := emitGetStr(rec, ".url")
		if rawURL == "" {
			continue
		}
		if !emitLimitValue(rawURL) {
			continue
		}

		props := map[string]interface{}{}
		if sc, ok := emitGetInt(rec, ".status"); ok {
			props["status_code"] = sc
		}
		if cl, ok := emitGetInt(rec, ".length"); ok {
			props["content_length"] = cl
		}
		if words, ok := emitGetInt(rec, ".words"); ok {
			props["word_count"] = words
		}

		result.Nodes = append(result.Nodes, emitURLNode(rawURL, tool, "web_recon", ctx.ScanID, props))

		chainNodes, chainRels := emitURLHostChain(rawURL, tool, "web_recon", ctx.ScanID, ctx.SessionTarget)
		result.Nodes = append(result.Nodes, chainNodes...)
		result.Rels = append(result.Rels, chainRels...)

		// Check for redirect locations.
		if redirectURL := emitGetStr(rec, ".redirectlocation"); redirectURL != "" {
			result.Nodes = append(result.Nodes, emitURLNode(redirectURL, tool, "web_recon", ctx.ScanID, nil))
			result.Rels = append(result.Rels, RelUpsert{
				FromLabel: LabelURL, FromKey: "full", FromValue: rawURL,
				ToLabel: LabelURL, ToKey: "full", ToValue: redirectURL,
				Type: RelRedirectTo,
			})
		}
	}

	emitDedup(result)
	return result, nil
}

// ── Emitter: tlsx ─────────────────────────────────────────────────────────

type TlsxEmitter struct{}

func (e *TlsxEmitter) Name() string { return "tlsx" }

func (e *TlsxEmitter) Emit(raw []byte, ctx EmitContext) (*EmitResult, error) {
	result := &EmitResult{}
	records := emitParseJSONL(raw)
	tool := ctx.SourceTool

	for _, rec := range records {
		host := emitGetStr(rec, ".host")
		if host == "" {
			continue
		}

		// Certificate node
		certHash := emitGetStr(rec, ".fingerprint_hash.sha256")
		cn := emitGetStr(rec, ".subject_cn")
		issuer := emitGetStr(rec, ".issuer_cn")
		notBefore := emitGetStr(rec, ".not_before")
		notAfter := emitGetStr(rec, ".not_after")

		if certHash != "" {
			certProps := map[string]interface{}{
				"source": tool,
				"cn":     cn,
				"issuer": issuer,
			}
			if notBefore != "" {
				certProps["not_before"] = notBefore
			}
			if notAfter != "" {
				certProps["not_after"] = notAfter
			}

			result.Nodes = append(result.Nodes, NodeUpsert{
				Label: LabelCertificate, Key: "sha256", KeyValue: certHash,
				Properties: certProps,
				Stage:      "tls", ScanID: ctx.ScanID,
			})

			// Host → PRESENTS → Certificate
			hostIP := host
			if idx := strings.Index(hostIP, ":"); idx > 0 {
				hostIP = hostIP[:idx]
			}
			if net.ParseIP(hostIP) != nil {
				result.Nodes = append(result.Nodes, emitHostNode(hostIP, tool, "tls", ctx.ScanID))
				result.Rels = append(result.Rels, RelUpsert{
					FromLabel: LabelHost, FromKey: "ip", FromValue: hostIP,
					ToLabel: LabelCertificate, ToKey: "sha256", ToValue: certHash,
					Type: RelPresents,
				})
			}
		}

		// SAN extraction → cyclical triggers
		sans := emitGetStrSlice(rec, ".subject_an")
		var newSubdomains []string
		for _, san := range sans {
			san = strings.TrimSuffix(strings.ToLower(san), ".")
			if san == "" || san == "*" {
				continue
			}
			// Strip wildcard prefix
			san = strings.TrimPrefix(san, "*.")
			if san == "" {
				continue
			}

			if emitIsIP(san) {
				// SAN contains IP → cyclical trigger to ip_host
				result.CyclicalTriggers = append(result.CyclicalTriggers, CyclicalTrigger{
					FromStage: "tls",
					ToStage:   "ip_host",
					Trigger:   "san_contains_ip",
					Assets:    []string{san},
				})
				result.Nodes = append(result.Nodes, emitHostNode(san, tool, "tls", ctx.ScanID))
			} else {
				// SAN is a hostname → new subdomain
				nodes, rels := emitSubdomainNodes(san, tool, ctx.ScanID, ctx.SessionTarget)
				result.Nodes = append(result.Nodes, nodes...)
				result.Rels = append(result.Rels, rels...)
				newSubdomains = append(newSubdomains, san)

				// Certificate → SAN_REVEALED → Subdomain
				if certHash != "" {
					result.Rels = append(result.Rels, RelUpsert{
						FromLabel: LabelCertificate, FromKey: "sha256", FromValue: certHash,
						ToLabel: LabelSubdomain, ToKey: "name", ToValue: san,
						Type: RelSANRevealed,
					})
				}
			}
		}

		// Emit cyclical trigger for SAN-revealed hostnames.
		if len(newSubdomains) > 0 {
			result.CyclicalTriggers = append(result.CyclicalTriggers, CyclicalTrigger{
				FromStage: "tls",
				ToStage:   "subdomain",
				Trigger:   "new_san_hostname",
				Assets:    newSubdomains,
			})
		}

		// TLS version / cipher info as properties on Host
		if tlsVersion := emitGetStr(rec, ".tls_version"); tlsVersion != "" {
			hostIP := host
			if idx := strings.Index(hostIP, ":"); idx > 0 {
				hostIP = hostIP[:idx]
			}
			if net.ParseIP(hostIP) != nil {
				result.Nodes = append(result.Nodes, NodeUpsert{
					Label: LabelHost, Key: "ip", KeyValue: hostIP,
					Properties: map[string]interface{}{
						"tls_version": tlsVersion,
						"source":      tool,
					},
					Stage: "tls", ScanID: ctx.ScanID,
				})
			}
		}

		// Cipher suite
		if cipher := emitGetStr(rec, ".cipher"); cipher != "" {
			hostIP := host
			if idx := strings.Index(hostIP, ":"); idx > 0 {
				hostIP = hostIP[:idx]
			}
			if net.ParseIP(hostIP) != nil {
				result.Nodes = append(result.Nodes, NodeUpsert{
					Label: LabelHost, Key: "ip", KeyValue: hostIP,
					Properties: map[string]interface{}{
						"tls_cipher": cipher,
					},
					Stage: "tls", ScanID: ctx.ScanID,
				})
			}
		}
	}

	emitDedup(result)
	return result, nil
}

// ── Emitter: gowitness ────────────────────────────────────────────────────

type GowitnessEmitter struct{}

func (e *GowitnessEmitter) Name() string { return "gowitness" }

func (e *GowitnessEmitter) Emit(raw []byte, ctx EmitContext) (*EmitResult, error) {
	result := &EmitResult{}
	records := emitParseJSONL(raw)
	if len(records) == 0 {
		// Try JSON array
		records = emitParseJSON(raw)
	}
	tool := ctx.SourceTool

	for _, rec := range records {
		rawURL := emitGetStr(rec, ".url")
		if rawURL == "" {
			rawURL = emitGetStr(rec, ".final_url")
		}
		if rawURL == "" {
			continue
		}
		if !emitLimitValue(rawURL) {
			continue
		}

		props := map[string]interface{}{}
		if sc, ok := emitGetInt(rec, ".response_code"); ok {
			props["status_code"] = sc
		}
		if title := emitGetStr(rec, ".title"); title != "" {
			props["title"] = title
		}
		if screenshot := emitGetStr(rec, ".filename"); screenshot != "" {
			props["screenshot_path"] = screenshot
		}

		result.Nodes = append(result.Nodes, emitURLNode(rawURL, tool, "web_recon", ctx.ScanID, props))

		chainNodes, chainRels := emitURLHostChain(rawURL, tool, "web_recon", ctx.ScanID, ctx.SessionTarget)
		result.Nodes = append(result.Nodes, chainNodes...)
		result.Rels = append(result.Rels, chainRels...)
	}

	emitDedup(result)
	return result, nil
}

// ── Emitter: arjun ────────────────────────────────────────────────────────

type ArjunEmitter struct{}

func (e *ArjunEmitter) Name() string { return "arjun" }

func (e *ArjunEmitter) Emit(raw []byte, ctx EmitContext) (*EmitResult, error) {
	result := &EmitResult{}
	tool := ctx.SourceTool

	// Arjun outputs JSON: { "url": { "params": ["param1", "param2"] } }
	// or: { "url": ["param1", "param2"] }
	records := emitParseJSON(raw)
	if len(records) == 0 {
		return result, nil
	}

	for _, rec := range records {
		for rawURL, val := range rec {
			if !strings.HasPrefix(rawURL, "http") {
				continue
			}

			// Extract parameter list
			var params []string
			switch v := val.(type) {
			case []interface{}:
				for _, item := range v {
					if s, ok := item.(string); ok {
						params = append(params, s)
					}
				}
			case map[string]interface{}:
				if paramsArr, ok := v["params"].([]interface{}); ok {
					for _, item := range paramsArr {
						if s, ok := item.(string); ok {
							params = append(params, s)
						}
					}
				}
			}

			// URL node
			result.Nodes = append(result.Nodes, emitURLNode(rawURL, tool, "web_recon", ctx.ScanID, nil))
			chainNodes, chainRels := emitURLHostChain(rawURL, tool, "web_recon", ctx.ScanID, ctx.SessionTarget)
			result.Nodes = append(result.Nodes, chainNodes...)
			result.Rels = append(result.Rels, chainRels...)

			// Parameter nodes
			for _, param := range params {
				paramID := fmt.Sprintf("%s?%s", rawURL, param)
				result.Nodes = append(result.Nodes, NodeUpsert{
					Label: LabelParameter, Key: "id", KeyValue: paramID,
					Properties: map[string]interface{}{
						"name": param, "source": tool,
					},
					Stage: "web_recon", ScanID: ctx.ScanID,
				})
				result.Rels = append(result.Rels, RelUpsert{
					FromLabel: LabelURL, FromKey: "full", FromValue: rawURL,
					ToLabel: LabelParameter, ToKey: "id", ToValue: paramID,
					Type: RelHasParameter,
				})
			}
		}
	}

	emitDedup(result)
	return result, nil
}

// ── Logging helper ────────────────────────────────────────────────────────

// LogEmitResult logs a summary of an emit result.
func LogEmitResult(tool string, result *EmitResult) {
	if result == nil || result.IsEmpty() {
		return
	}
	log.Printf("[emitter:%s] Emitted %d nodes, %d rels, %d cyclical triggers",
		tool, len(result.Nodes), len(result.Rels), len(result.CyclicalTriggers))
	for _, ct := range result.CyclicalTriggers {
		log.Printf("[emitter:%s]   cycle: %s → %s (%s) with %d assets",
			tool, ct.FromStage, ct.ToStage, ct.Trigger, len(ct.Assets))
	}
}

// ── JSON path navigation (local to assetgraph package) ────────────────────

// emitNavigatePath walks a JSON object following a dot-path like ".foo.bar[]".
func emitNavigatePath(obj interface{}, path string) interface{} {
	if path == "" || path == "." {
		return obj
	}
	path = strings.TrimPrefix(path, ".")
	parts := emitSplitPath(path)
	current := obj

	for _, part := range parts {
		if current == nil {
			return nil
		}
		isArray := strings.HasSuffix(part, "[]")
		key := strings.TrimSuffix(part, "[]")

		if key != "" {
			m, ok := current.(map[string]interface{})
			if !ok {
				return nil
			}
			current = m[key]
		}
		if isArray {
			if arr, ok := current.([]interface{}); ok {
				current = interface{}(arr)
			}
		}
	}
	return current
}

// emitSplitPath splits "foo.bar[].baz" into ["foo", "bar[]", "baz"].
func emitSplitPath(path string) []string {
	var parts []string
	var current strings.Builder
	for i := 0; i < len(path); i++ {
		if path[i] == '.' {
			if current.Len() > 0 {
				parts = append(parts, current.String())
				current.Reset()
			}
		} else {
			current.WriteByte(path[i])
		}
	}
	if current.Len() > 0 {
		parts = append(parts, current.String())
	}
	return parts
}

// ── Regex cache (local to assetgraph package) ─────────────────────────────

var emitRegexCache = struct {
	sync.RWMutex
	m map[string]*regexp.Regexp
}{m: make(map[string]*regexp.Regexp)}

func emitCachedCompile(pattern string) (*regexp.Regexp, error) {
	emitRegexCache.RLock()
	if re, ok := emitRegexCache.m[pattern]; ok {
		emitRegexCache.RUnlock()
		return re, nil
	}
	emitRegexCache.RUnlock()

	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil, err
	}

	emitRegexCache.Lock()
	emitRegexCache.m[pattern] = re
	emitRegexCache.Unlock()
	return re, nil
}
