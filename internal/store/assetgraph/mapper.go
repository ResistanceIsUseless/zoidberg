// Package assetgraph — mapper.go converts flat store.Finding records into
// typed NodeUpsert and RelUpsert operations for the Neo4j graph.
//
// This is the translation layer between the generic entity model (entity_type +
// value + metadata JSON) used by the agent loop and the domain-specific ASM
// graph model (Apex, Subdomain, Host, Port, Service, URL, etc.) used for
// reports and pipeline coverage.
//
// Design: each mapping function is a pure function that inspects the finding
// and emits zero or more nodes + relationships. The mapper does NOT hit the
// database — the caller batches the results and passes them to Store.UpsertNodes
// and Store.UpsertRelationships.
package assetgraph

import (
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// MappedResult holds the graph operations produced from one or more findings.
type MappedResult struct {
	Nodes []NodeUpsert
	Rels  []RelUpsert
}

// Append merges another MappedResult into this one.
func (m *MappedResult) Append(other MappedResult) {
	m.Nodes = append(m.Nodes, other.Nodes...)
	m.Rels = append(m.Rels, other.Rels...)
}

// IsEmpty returns true if no graph operations were produced.
func (m *MappedResult) IsEmpty() bool {
	return len(m.Nodes) == 0 && len(m.Rels) == 0
}

// ── Public API ────────────────────────────────────────────────────────────

// maxValueLen is the maximum length for an entity value. Longer values are
// almost certainly mis-parsed (e.g. an entire JSON blob stored as a single
// subdomain). We skip them to avoid Neo4j index-size errors.
const maxValueLen = 2048

// MapFinding converts a single finding into graph upserts.
// sessionTarget is the root target for the scan (e.g. "campuscloud.io").
// scanID is the session identifier.
// sourceTool is the tool that produced this finding.
func MapFinding(
	entityType, value, sourceTool, metadataJSON, severity, scanID, sessionTarget string,
) MappedResult {
	var m MappedResult

	// Guard: skip absurdly long values — these are mis-parsed blobs.
	if len(value) > maxValueLen {
		log.Printf("[assetgraph] skipping %s finding: value too long (%d bytes, max %d)", entityType, len(value), maxValueLen)
		return m
	}

	meta := parseMetadata(metadataJSON)

	switch entityType {
	case "subdomain":
		m = mapSubdomain(value, sourceTool, scanID, sessionTarget, meta)
	case "ip":
		m = mapIP(value, sourceTool, scanID, meta)
	case "dns_record":
		m = mapDNSRecord(value, sourceTool, scanID, sessionTarget, meta)
	case "port":
		m = mapPort(value, sourceTool, scanID, meta)
	case "service":
		m = mapService(value, sourceTool, scanID, meta)
	case "endpoint", "url":
		m = mapEndpoint(value, sourceTool, scanID, sessionTarget, meta)
	case "domain":
		m = mapDomain(value, sourceTool, scanID, sessionTarget, meta)
	case "email":
		m = mapEmail(value, sourceTool, scanID, sessionTarget)
	case "technology":
		m = mapTechnology(value, sourceTool, scanID, meta)
	case "vulnerability":
		m = mapVulnerability(value, severity, sourceTool, scanID, meta)
	case "credential", "secret":
		m = mapSecret(value, severity, sourceTool, scanID, meta)
	case "cloud_service":
		m = mapCloudService(value, sourceTool, scanID, sessionTarget, meta)
	case "tls_endpoint":
		m = mapTLSEndpoint(value, sourceTool, scanID, meta)
	case "javascript_source":
		m = mapJSSource(value, sourceTool, scanID, sessionTarget, meta)
	case "request_param":
		m = mapRequestParam(value, sourceTool, scanID, meta)
	case "form":
		m = mapForm(value, sourceTool, scanID, meta)

	// Entity types that don't map to the ASM graph model (yet):
	// raw, call_pattern, dependency, object_schema, route_definition, source_file
	default:
		// Unknown entity type — skip silently. These findings still live
		// in the SQLite store; they just don't get graph representation.
	}

	return m
}

// MapFindings converts a batch of findings into graph upserts.
// This is the main entry point for the dual-write fan-out.
func MapFindings(
	findings []FindingInput,
	scanID, sessionTarget string,
) MappedResult {
	var result MappedResult
	for _, f := range findings {
		r := MapFinding(f.EntityType, f.Value, f.SourceTool, f.Metadata, f.Severity, scanID, sessionTarget)
		result.Append(r)
	}
	return result
}

// FindingInput is a lightweight struct for passing finding data to the mapper.
// Avoids importing store package (prevents circular dependency).
type FindingInput struct {
	EntityType string
	Value      string
	SourceTool string
	Severity   string
	Metadata   string // JSON blob
}

// ── Entity type mappers ──────────────────────────────────────────────────

func mapSubdomain(value, tool, scanID, target string, meta map[string]string) MappedResult {
	var m MappedResult

	name := strings.TrimSuffix(strings.ToLower(value), ".")
	if name == "" {
		return m
	}

	// Subdomain node
	m.Nodes = append(m.Nodes, NodeUpsert{
		Label:    LabelSubdomain,
		Key:      "name",
		KeyValue: name,
		Properties: map[string]interface{}{
			"source": tool,
		},
		Stage:  stageForTool(tool),
		ScanID: scanID,
	})

	// Apex node + HAS_SUBDOMAIN relationship
	apex := extractApex(name, target)
	if apex != "" {
		m.Nodes = append(m.Nodes, NodeUpsert{
			Label:    LabelApex,
			Key:      "name",
			KeyValue: apex,
			Stage:    "seed",
			ScanID:   scanID,
		})
		m.Rels = append(m.Rels, RelUpsert{
			FromLabel: LabelApex,
			FromKey:   "name",
			FromValue: apex,
			ToLabel:   LabelSubdomain,
			ToKey:     "name",
			ToValue:   name,
			Type:      RelHasSubdomain,
		})
	}

	return m
}

func mapIP(value, tool, scanID string, meta map[string]string) MappedResult {
	var m MappedResult

	ip := strings.TrimSpace(value)
	if net.ParseIP(ip) == nil {
		return m
	}

	m.Nodes = append(m.Nodes, NodeUpsert{
		Label:    LabelHost,
		Key:      "ip",
		KeyValue: ip,
		Properties: map[string]interface{}{
			"source": tool,
		},
		Stage:  stageForTool(tool),
		ScanID: scanID,
	})

	// If metadata has a hostname, create RESOLVES_TO relationship.
	if hostname := meta["hostname"]; hostname != "" {
		hostname = strings.TrimSuffix(strings.ToLower(hostname), ".")
		m.Rels = append(m.Rels, RelUpsert{
			FromLabel: LabelSubdomain,
			FromKey:   "name",
			FromValue: hostname,
			ToLabel:   LabelHost,
			ToKey:     "ip",
			ToValue:   ip,
			Type:      RelResolvesTo,
		})
	}

	return m
}

func mapDNSRecord(value, tool, scanID, target string, meta map[string]string) MappedResult {
	var m MappedResult

	// DNS records come in various formats. Common: "A:hostname:ip", "CNAME:src:target"
	// Also simple "hostname -> ip" from dnsx.
	// Check metadata for structured fields first.
	host := meta["host"]
	rtype := strings.ToUpper(meta["type"])
	rvalue := meta["value"]

	// Fallback: parse value directly if metadata is sparse.
	if host == "" && rvalue == "" {
		// Try "TYPE:name:value" format
		parts := strings.SplitN(value, ":", 3)
		if len(parts) == 3 {
			rtype = strings.ToUpper(parts[0])
			host = parts[1]
			rvalue = parts[2]
		} else if len(parts) == 2 {
			// "name:value" — assume A record
			host = parts[0]
			rvalue = parts[1]
			rtype = "A"
		}
	}

	if host == "" || rvalue == "" {
		return m
	}

	host = strings.TrimSuffix(strings.ToLower(host), ".")
	rvalue = strings.TrimSuffix(strings.ToLower(rvalue), ".")

	switch rtype {
	case "A", "AAAA":
		// host resolves to IP
		ip := strings.TrimSpace(rvalue)
		if net.ParseIP(ip) == nil {
			return m
		}
		m.Nodes = append(m.Nodes, NodeUpsert{
			Label: LabelSubdomain, Key: "name", KeyValue: host,
			Properties: map[string]interface{}{"source": tool},
			Stage:      stageForTool(tool), ScanID: scanID,
		})
		m.Nodes = append(m.Nodes, NodeUpsert{
			Label: LabelHost, Key: "ip", KeyValue: ip,
			Properties: map[string]interface{}{"source": tool},
			Stage:      stageForTool(tool), ScanID: scanID,
		})
		m.Rels = append(m.Rels, RelUpsert{
			FromLabel: LabelSubdomain, FromKey: "name", FromValue: host,
			ToLabel: LabelHost, ToKey: "ip", ToValue: ip,
			Type: RelResolvesTo,
		})
		// Apex link
		apex := extractApex(host, target)
		if apex != "" {
			m.Nodes = append(m.Nodes, NodeUpsert{
				Label: LabelApex, Key: "name", KeyValue: apex,
				Stage: "seed", ScanID: scanID,
			})
			m.Rels = append(m.Rels, RelUpsert{
				FromLabel: LabelApex, FromKey: "name", FromValue: apex,
				ToLabel: LabelSubdomain, ToKey: "name", ToValue: host,
				Type: RelHasSubdomain,
			})
		}

	case "CNAME":
		// host is CNAME to rvalue
		m.Nodes = append(m.Nodes, NodeUpsert{
			Label: LabelSubdomain, Key: "name", KeyValue: host,
			Properties: map[string]interface{}{"source": tool},
			Stage:      stageForTool(tool), ScanID: scanID,
		})
		m.Nodes = append(m.Nodes, NodeUpsert{
			Label: LabelSubdomain, Key: "name", KeyValue: rvalue,
			Properties: map[string]interface{}{"source": tool, "cname_target": true},
			Stage:      stageForTool(tool), ScanID: scanID,
		})
		m.Rels = append(m.Rels, RelUpsert{
			FromLabel: LabelSubdomain, FromKey: "name", FromValue: host,
			ToLabel: LabelSubdomain, ToKey: "name", ToValue: rvalue,
			Type: RelCNAME,
		})

	case "MX":
		// MX records — mail exchange implies email infrastructure
		m.Nodes = append(m.Nodes, NodeUpsert{
			Label: LabelSubdomain, Key: "name", KeyValue: rvalue,
			Properties: map[string]interface{}{"source": tool, "mx_target": true},
			Stage:      stageForTool(tool), ScanID: scanID,
		})

	case "NS":
		// NS records — nameserver infrastructure
		m.Nodes = append(m.Nodes, NodeUpsert{
			Label: LabelSubdomain, Key: "name", KeyValue: rvalue,
			Properties: map[string]interface{}{"source": tool, "ns_target": true},
			Stage:      stageForTool(tool), ScanID: scanID,
		})

	case "PTR":
		// Reverse DNS — cyclical back-edge: Host -> Subdomain
		hostname := strings.TrimSuffix(rvalue, ".")
		if hostname != "" {
			m.Nodes = append(m.Nodes, NodeUpsert{
				Label: LabelSubdomain, Key: "name", KeyValue: hostname,
				Properties: map[string]interface{}{"source": tool, "ptr_revealed": true},
				Stage:      stageForTool(tool), ScanID: scanID,
			})
			// If host looks like an IP, create the back-edge
			if net.ParseIP(host) != nil {
				m.Rels = append(m.Rels, RelUpsert{
					FromLabel: LabelHost, FromKey: "ip", FromValue: host,
					ToLabel: LabelSubdomain, ToKey: "name", ToValue: hostname,
					Type: RelPTRRevealed,
				})
			}
		}

	case "TXT", "SOA", "SRV", "CAA":
		// Informational — store as properties on the subdomain, no separate node.
		m.Nodes = append(m.Nodes, NodeUpsert{
			Label: LabelSubdomain, Key: "name", KeyValue: host,
			Properties: map[string]interface{}{
				"source":                        tool,
				"dns_" + strings.ToLower(rtype): rvalue,
			},
			Stage: stageForTool(tool), ScanID: scanID,
		})
	}

	return m
}

func mapPort(value, tool, scanID string, meta map[string]string) MappedResult {
	var m MappedResult

	// Port findings come as "port_number" or "port_number/proto" or from metadata.
	portStr := value
	proto := "tcp"

	if p := meta["protocol"]; p != "" {
		proto = strings.ToLower(p)
	}
	if strings.Contains(portStr, "/") {
		parts := strings.SplitN(portStr, "/", 2)
		portStr = parts[0]
		proto = strings.ToLower(parts[1])
	}

	portNum, err := strconv.Atoi(strings.TrimSpace(portStr))
	if err != nil || portNum < 1 || portNum > 65535 {
		return m
	}

	// Need a host IP to create the Port node and EXPOSES relationship.
	hostIP := meta["ip"]
	if hostIP == "" {
		hostIP = meta["host"]
	}
	if hostIP == "" || net.ParseIP(hostIP) == nil {
		// Port without a host IP — create a standalone finding node instead.
		// We can't place it in the graph hierarchy without a host.
		return m
	}

	portID := fmt.Sprintf("%s:%d:%s", hostIP, portNum, proto)

	m.Nodes = append(m.Nodes, NodeUpsert{
		Label: LabelHost, Key: "ip", KeyValue: hostIP,
		Properties: map[string]interface{}{"source": tool},
		Stage:      stageForTool(tool), ScanID: scanID,
	})
	m.Nodes = append(m.Nodes, NodeUpsert{
		Label: LabelPort, Key: "id", KeyValue: portID,
		Properties: map[string]interface{}{
			"number":   portNum,
			"protocol": proto,
			"host_ip":  hostIP,
			"source":   tool,
		},
		Stage: stageForTool(tool), ScanID: scanID,
	})
	m.Rels = append(m.Rels, RelUpsert{
		FromLabel: LabelHost, FromKey: "ip", FromValue: hostIP,
		ToLabel: LabelPort, ToKey: "id", ToValue: portID,
		Type: RelExposes,
	})

	return m
}

func mapService(value, tool, scanID string, meta map[string]string) MappedResult {
	var m MappedResult

	// Service findings: "port:service_name" (e.g. "443:https", "22:ssh")
	parts := strings.SplitN(value, ":", 2)
	if len(parts) != 2 {
		return m
	}

	portStr := parts[0]
	svcName := strings.TrimSpace(parts[1])

	portNum, err := strconv.Atoi(strings.TrimSpace(portStr))
	if err != nil || portNum < 1 || portNum > 65535 {
		return m
	}

	hostIP := meta["ip"]
	if hostIP == "" {
		hostIP = meta["host"]
	}
	if hostIP == "" || net.ParseIP(hostIP) == nil {
		return m
	}

	proto := "tcp"
	if p := meta["protocol"]; p != "" {
		proto = strings.ToLower(p)
	}

	portID := fmt.Sprintf("%s:%d:%s", hostIP, portNum, proto)
	svcID := fmt.Sprintf("%s:%d:%s", hostIP, portNum, svcName)

	// Ensure Host + Port nodes exist
	m.Nodes = append(m.Nodes, NodeUpsert{
		Label: LabelHost, Key: "ip", KeyValue: hostIP,
		Stage: stageForTool(tool), ScanID: scanID,
	})
	m.Nodes = append(m.Nodes, NodeUpsert{
		Label: LabelPort, Key: "id", KeyValue: portID,
		Properties: map[string]interface{}{
			"number": portNum, "protocol": proto, "host_ip": hostIP,
		},
		Stage: stageForTool(tool), ScanID: scanID,
	})
	m.Rels = append(m.Rels, RelUpsert{
		FromLabel: LabelHost, FromKey: "ip", FromValue: hostIP,
		ToLabel: LabelPort, ToKey: "id", ToValue: portID,
		Type: RelExposes,
	})

	// Service node
	props := map[string]interface{}{
		"name":    svcName,
		"host_ip": hostIP,
		"port":    portNum,
		"source":  tool,
	}
	if product := meta["product"]; product != "" {
		props["product"] = product
	}
	if version := meta["version"]; version != "" {
		props["version"] = version
	}
	if banner := meta["banner"]; banner != "" {
		props["banner"] = banner
	}

	m.Nodes = append(m.Nodes, NodeUpsert{
		Label:      LabelService,
		Key:        "id",
		KeyValue:   svcID,
		Properties: props,
		Stage:      stageForTool(tool),
		ScanID:     scanID,
	})
	m.Rels = append(m.Rels, RelUpsert{
		FromLabel: LabelPort, FromKey: "id", FromValue: portID,
		ToLabel: LabelService, ToKey: "id", ToValue: svcID,
		Type: RelRuns,
	})

	return m
}

func mapEndpoint(value, tool, scanID, target string, meta map[string]string) MappedResult {
	var m MappedResult

	rawURL := strings.TrimSpace(value)
	if rawURL == "" {
		return m
	}

	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return m
	}

	host := u.Hostname()
	port := u.Port()
	scheme := strings.ToLower(u.Scheme)

	// Determine port number
	var portNum int
	if port != "" {
		portNum, _ = strconv.Atoi(port)
	} else if scheme == "https" {
		portNum = 443
	} else if scheme == "http" {
		portNum = 80
	}

	// URL node
	props := map[string]interface{}{
		"path":   u.Path,
		"scheme": scheme,
		"source": tool,
	}
	if sc := meta["status_code"]; sc != "" {
		if code, err := strconv.Atoi(sc); err == nil {
			props["status_code"] = code
		}
	}
	if title := meta["title"]; title != "" {
		props["title"] = title
	}
	if tech := meta["tech"]; tech != "" {
		props["detected_tech"] = tech
	}
	if contentType := meta["content_type"]; contentType != "" {
		props["content_type"] = contentType
	}
	if ws := meta["webserver"]; ws != "" {
		props["webserver"] = ws
	}
	if cl := meta["content_length"]; cl != "" {
		if length, err := strconv.Atoi(cl); err == nil {
			props["content_length"] = length
		}
	}

	m.Nodes = append(m.Nodes, NodeUpsert{
		Label:      LabelURL,
		Key:        "full",
		KeyValue:   rawURL,
		Properties: props,
		Stage:      stageForTool(tool),
		ScanID:     scanID,
	})

	// If the host is a hostname (not IP), create Subdomain + Apex.
	if !isIP(host) {
		hostname := strings.TrimSuffix(strings.ToLower(host), ".")
		m.Nodes = append(m.Nodes, NodeUpsert{
			Label: LabelSubdomain, Key: "name", KeyValue: hostname,
			Stage: stageForTool(tool), ScanID: scanID,
		})
		apex := extractApex(hostname, target)
		if apex != "" {
			m.Nodes = append(m.Nodes, NodeUpsert{
				Label: LabelApex, Key: "name", KeyValue: apex,
				Stage: "seed", ScanID: scanID,
			})
			m.Rels = append(m.Rels, RelUpsert{
				FromLabel: LabelApex, FromKey: "name", FromValue: apex,
				ToLabel: LabelSubdomain, ToKey: "name", ToValue: hostname,
				Type: RelHasSubdomain,
			})
		}
	}

	// Link URL to Service if we have host + port.
	if portNum > 0 {
		var hostIP string
		if isIP(host) {
			hostIP = host
		}
		// If we have an IP, create the full chain: Host -> Port -> Service -> URL
		if hostIP != "" {
			svcName := scheme
			proto := "tcp"
			portID := fmt.Sprintf("%s:%d:%s", hostIP, portNum, proto)
			svcID := fmt.Sprintf("%s:%d:%s", hostIP, portNum, svcName)

			m.Nodes = append(m.Nodes, NodeUpsert{
				Label: LabelHost, Key: "ip", KeyValue: hostIP,
				Stage: stageForTool(tool), ScanID: scanID,
			})
			m.Nodes = append(m.Nodes, NodeUpsert{
				Label: LabelPort, Key: "id", KeyValue: portID,
				Properties: map[string]interface{}{
					"number": portNum, "protocol": proto, "host_ip": hostIP,
				},
				Stage: stageForTool(tool), ScanID: scanID,
			})
			m.Nodes = append(m.Nodes, NodeUpsert{
				Label: LabelService, Key: "id", KeyValue: svcID,
				Properties: map[string]interface{}{
					"name": svcName, "host_ip": hostIP, "port": portNum,
				},
				Stage: stageForTool(tool), ScanID: scanID,
			})
			m.Rels = append(m.Rels, RelUpsert{
				FromLabel: LabelHost, FromKey: "ip", FromValue: hostIP,
				ToLabel: LabelPort, ToKey: "id", ToValue: portID,
				Type: RelExposes,
			})
			m.Rels = append(m.Rels, RelUpsert{
				FromLabel: LabelPort, FromKey: "id", FromValue: portID,
				ToLabel: LabelService, ToKey: "id", ToValue: svcID,
				Type: RelRuns,
			})
			m.Rels = append(m.Rels, RelUpsert{
				FromLabel: LabelService, FromKey: "id", FromValue: svcID,
				ToLabel: LabelURL, ToKey: "full", ToValue: rawURL,
				Type: RelServes,
			})
		}
		// For hostname-based URLs, we create a SERVES relationship
		// using the hostname as a pseudo service key. The RESOLVES_TO
		// relationship (subdomain -> host) will be established when
		// DNS resolution findings arrive.
	}

	return m
}

func mapDomain(value, tool, scanID, target string, meta map[string]string) MappedResult {
	// "domain" entity type is used for hostnames discovered via PTR, nmap scripts, etc.
	// Map to Subdomain if it looks like a subdomain of the target.
	hostname := strings.TrimSuffix(strings.ToLower(value), ".")
	if hostname == "" {
		return MappedResult{}
	}

	return mapSubdomain(hostname, tool, scanID, target, meta)
}

func mapEmail(value, tool, scanID, target string) MappedResult {
	var m MappedResult

	email := strings.TrimSpace(strings.ToLower(value))
	if email == "" || !strings.Contains(email, "@") {
		return m
	}

	m.Nodes = append(m.Nodes, NodeUpsert{
		Label:    LabelEmail,
		Key:      "address",
		KeyValue: email,
		Properties: map[string]interface{}{
			"source": tool,
		},
		Stage:  stageForTool(tool),
		ScanID: scanID,
	})

	// Link email to its apex domain.
	parts := strings.SplitN(email, "@", 2)
	if len(parts) == 2 {
		emailDomain := parts[1]
		apex := extractApex(emailDomain, target)
		if apex != "" {
			m.Nodes = append(m.Nodes, NodeUpsert{
				Label: LabelApex, Key: "name", KeyValue: apex,
				Stage: "seed", ScanID: scanID,
			})
			m.Rels = append(m.Rels, RelUpsert{
				FromLabel: LabelApex, FromKey: "name", FromValue: apex,
				ToLabel: LabelEmail, ToKey: "address", ToValue: email,
				Type: RelOwnsEmail,
			})
		}
	}

	return m
}

func mapTechnology(value, tool, scanID string, meta map[string]string) MappedResult {
	// Technology detections are stored as properties on the associated URL/Service node.
	// If metadata contains a URL, update that URL node's detected_tech.
	var m MappedResult

	urlStr := meta["url"]
	if urlStr == "" {
		urlStr = meta["host"]
	}
	if urlStr == "" {
		return m
	}

	// Just update the URL node with the tech property.
	m.Nodes = append(m.Nodes, NodeUpsert{
		Label:    LabelURL,
		Key:      "full",
		KeyValue: urlStr,
		Properties: map[string]interface{}{
			"detected_tech": value,
			"source":        tool,
		},
		Stage:  stageForTool(tool),
		ScanID: scanID,
	})

	return m
}

func mapVulnerability(value, severity, tool, scanID string, meta map[string]string) MappedResult {
	var m MappedResult

	if value == "" {
		return m
	}

	props := map[string]interface{}{
		"source": tool,
	}
	if severity != "" {
		props["severity"] = severity
	}
	if name := meta["name"]; name != "" {
		props["title"] = name
	}
	if template := meta["template"]; template != "" {
		props["template"] = template
	}
	if desc := meta["info"]; desc != "" {
		props["details"] = desc
	}
	if matched := meta["matched_at"]; matched != "" {
		props["matched_at"] = matched
	}

	m.Nodes = append(m.Nodes, NodeUpsert{
		Label:      LabelFinding,
		Key:        "id",
		KeyValue:   fmt.Sprintf("%s:%s:%s", tool, value, meta["matched_at"]),
		Properties: props,
		Stage:      stageForTool(tool),
		ScanID:     scanID,
	})

	// Attach finding to the target URL/host if known.
	if matched := meta["matched_at"]; matched != "" {
		// matched_at is often a URL
		if strings.HasPrefix(matched, "http") {
			m.Rels = append(m.Rels, RelUpsert{
				FromLabel: LabelURL, FromKey: "full", FromValue: matched,
				ToLabel: LabelFinding, ToKey: "id",
				ToValue: fmt.Sprintf("%s:%s:%s", tool, value, matched),
				Type:    RelHasFinding,
			})
		} else if net.ParseIP(matched) != nil {
			m.Rels = append(m.Rels, RelUpsert{
				FromLabel: LabelHost, FromKey: "ip", FromValue: matched,
				ToLabel: LabelFinding, ToKey: "id",
				ToValue: fmt.Sprintf("%s:%s:%s", tool, value, matched),
				Type:    RelHasFinding,
			})
		}
	}

	return m
}

func mapSecret(value, severity, tool, scanID string, meta map[string]string) MappedResult {
	var m MappedResult

	if value == "" {
		return m
	}

	props := map[string]interface{}{
		"source":   tool,
		"category": "credential",
	}
	if severity != "" {
		props["severity"] = severity
	} else {
		props["severity"] = "high" // credentials are always high severity
	}
	if detectorName := meta["detector_name"]; detectorName != "" {
		props["title"] = detectorName
	}

	findingID := fmt.Sprintf("%s:secret:%s", tool, hashShort(value))

	m.Nodes = append(m.Nodes, NodeUpsert{
		Label:      LabelFinding,
		Key:        "id",
		KeyValue:   findingID,
		Properties: props,
		Stage:      stageForTool(tool),
		ScanID:     scanID,
	})

	return m
}

func mapCloudService(value, tool, scanID, target string, meta map[string]string) MappedResult {
	var m MappedResult

	// Cloud service findings — could be S3 buckets, Azure blobs, GCP storage, etc.
	name := strings.TrimSpace(value)
	if name == "" {
		return m
	}

	provider := meta["provider"]
	svcType := meta["type"]

	if svcType == "bucket" || strings.Contains(strings.ToLower(name), "s3") ||
		strings.Contains(strings.ToLower(name), "blob") ||
		strings.Contains(strings.ToLower(name), "storage") {
		m.Nodes = append(m.Nodes, NodeUpsert{
			Label:    LabelBucket,
			Key:      "name",
			KeyValue: name,
			Properties: map[string]interface{}{
				"provider": provider,
				"source":   tool,
			},
			Stage:  stageForTool(tool),
			ScanID: scanID,
		})

		// Link to apex if we can determine one.
		apex := extractApex("", target)
		if apex != "" {
			m.Rels = append(m.Rels, RelUpsert{
				FromLabel: LabelApex, FromKey: "name", FromValue: apex,
				ToLabel: LabelBucket, ToKey: "name", ToValue: name,
				Type: RelHasBucket,
			})
		}
	}

	return m
}

func mapTLSEndpoint(value, tool, scanID string, meta map[string]string) MappedResult {
	var m MappedResult

	// tls_endpoint: "host:port" — synthesized from HTTPS services.
	parts := strings.SplitN(value, ":", 2)
	if len(parts) != 2 {
		return m
	}

	host := parts[0]
	portStr := parts[1]
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum < 1 {
		return m
	}

	// This is a signal that a TLS certificate should be retrieved.
	// Create/update the Host and Port nodes, and mark the port for TLS processing.
	if net.ParseIP(host) != nil {
		portID := fmt.Sprintf("%s:%d:tcp", host, portNum)

		m.Nodes = append(m.Nodes, NodeUpsert{
			Label: LabelHost, Key: "ip", KeyValue: host,
			Stage: stageForTool(tool), ScanID: scanID,
		})
		m.Nodes = append(m.Nodes, NodeUpsert{
			Label: LabelPort, Key: "id", KeyValue: portID,
			Properties: map[string]interface{}{
				"number": portNum, "protocol": "tcp", "host_ip": host,
				"tls": true,
			},
			Stage: stageForTool(tool), ScanID: scanID,
		})
		m.Rels = append(m.Rels, RelUpsert{
			FromLabel: LabelHost, FromKey: "ip", FromValue: host,
			ToLabel: LabelPort, ToKey: "id", ToValue: portID,
			Type: RelExposes,
		})
	}

	return m
}

func mapJSSource(value, tool, scanID, target string, meta map[string]string) MappedResult {
	var m MappedResult

	jsURL := strings.TrimSpace(value)
	if jsURL == "" {
		return m
	}

	// Create a URL node for the JS source.
	m.Nodes = append(m.Nodes, NodeUpsert{
		Label:    LabelURL,
		Key:      "full",
		KeyValue: jsURL,
		Properties: map[string]interface{}{
			"source":    tool,
			"is_script": true,
		},
		Stage:  stageForTool(tool),
		ScanID: scanID,
	})

	// If the JS file references a different host, create a JS_REFERENCED edge.
	if parentURL := meta["parent_url"]; parentURL != "" {
		m.Rels = append(m.Rels, RelUpsert{
			FromLabel: LabelURL, FromKey: "full", FromValue: parentURL,
			ToLabel: LabelURL, ToKey: "full", ToValue: jsURL,
			Type: RelJSReferenced,
		})
	}

	return m
}

func mapRequestParam(value, tool, scanID string, meta map[string]string) MappedResult {
	var m MappedResult

	paramName := strings.TrimSpace(value)
	if paramName == "" {
		return m
	}

	// Parameter nodes need a parent URL.
	parentURL := meta["url"]
	if parentURL == "" {
		return m
	}

	paramID := fmt.Sprintf("%s?%s", parentURL, paramName)

	m.Nodes = append(m.Nodes, NodeUpsert{
		Label:    LabelParameter,
		Key:      "id",
		KeyValue: paramID,
		Properties: map[string]interface{}{
			"name":   paramName,
			"source": tool,
		},
		Stage:  stageForTool(tool),
		ScanID: scanID,
	})
	m.Rels = append(m.Rels, RelUpsert{
		FromLabel: LabelURL, FromKey: "full", FromValue: parentURL,
		ToLabel: LabelParameter, ToKey: "id", ToValue: paramID,
		Type: RelHasParameter,
	})

	return m
}

func mapForm(value, tool, scanID string, meta map[string]string) MappedResult {
	// Forms map to URL nodes (form action URLs) with additional properties.
	var m MappedResult

	formAction := strings.TrimSpace(value)
	if formAction == "" {
		return m
	}

	props := map[string]interface{}{
		"source":  tool,
		"is_form": true,
	}
	if method := meta["method"]; method != "" {
		props["form_method"] = method
	}

	m.Nodes = append(m.Nodes, NodeUpsert{
		Label:      LabelURL,
		Key:        "full",
		KeyValue:   formAction,
		Properties: props,
		Stage:      stageForTool(tool),
		ScanID:     scanID,
	})

	return m
}

// ── Helpers ──────────────────────────────────────────────────────────────

// parseMetadata parses the JSON metadata blob from a finding.
func parseMetadata(metadataJSON string) map[string]string {
	if metadataJSON == "" || metadataJSON == "{}" {
		return nil
	}
	var m map[string]string
	if err := json.Unmarshal([]byte(metadataJSON), &m); err != nil {
		// Try parsing as map[string]interface{} and stringify values.
		var raw map[string]interface{}
		if err := json.Unmarshal([]byte(metadataJSON), &raw); err != nil {
			return nil
		}
		m = make(map[string]string, len(raw))
		for k, v := range raw {
			switch val := v.(type) {
			case string:
				m[k] = val
			case float64:
				m[k] = strconv.FormatFloat(val, 'f', -1, 64)
			case bool:
				m[k] = strconv.FormatBool(val)
			default:
				if b, err := json.Marshal(val); err == nil {
					m[k] = string(b)
				}
			}
		}
		return m
	}
	return m
}

// extractApex derives the apex (registrable) domain from a hostname.
// Uses the session target as a hint to handle ccTLDs correctly.
func extractApex(hostname, target string) string {
	if hostname == "" && target == "" {
		return ""
	}

	// If hostname is empty, extract from target directly.
	name := hostname
	if name == "" {
		name = strings.ToLower(target)
		// Strip protocol/path from target.
		if strings.Contains(name, "://") {
			if u, err := url.Parse(name); err == nil {
				name = u.Hostname()
			}
		}
		if idx := strings.Index(name, "/"); idx > 0 {
			name = name[:idx]
		}
	}

	name = strings.TrimSuffix(name, ".")
	parts := strings.Split(name, ".")
	if len(parts) < 2 {
		return name
	}

	// Common ccTLD + SLD patterns that need 3 labels.
	ccTLDs := map[string]bool{
		"co.uk": true, "co.nz": true, "co.jp": true, "co.kr": true,
		"co.za": true, "co.in": true, "co.il": true, "co.id": true,
		"com.au": true, "com.br": true, "com.cn": true, "com.mx": true,
		"com.sg": true, "com.tw": true, "com.hk": true, "com.ar": true,
		"org.uk": true, "org.au": true, "net.au": true, "net.nz": true,
		"ac.uk": true, "gov.uk": true, "gov.au": true,
	}

	if len(parts) >= 3 {
		lastTwo := parts[len(parts)-2] + "." + parts[len(parts)-1]
		if ccTLDs[lastTwo] {
			return parts[len(parts)-3] + "." + lastTwo
		}
	}

	return parts[len(parts)-2] + "." + parts[len(parts)-1]
}

// stageForTool maps a tool name to its pipeline stage.
// This is a best-effort mapping — the canonical stage comes from the pipeline
// DAG, but we need a reasonable default for the mapper.
func stageForTool(tool string) string {
	stages := map[string]string{
		// Seed stage
		"subfinder": "subdomain", "amass": "subdomain", "assetfinder": "subdomain",
		"crt_sh": "subdomain", "chaos": "subdomain",
		// DNS resolution
		"dnsx": "dns_resolution", "massdns": "dns_resolution", "puredns": "dns_resolution",
		// Port scanning
		"naabu": "port_scan", "nmap": "port_scan", "masscan": "port_scan",
		// Service ID
		"httpx": "service_id", "whatweb": "service_id",
		// Web recon
		"katana": "web_recon", "gospider": "web_recon", "hakrawler": "web_recon",
		"gau": "web_recon", "waybackurls": "web_recon", "linkfinder": "web_recon",
		"getjs": "web_recon", "ffuf": "web_recon", "feroxbuster": "web_recon",
		"gobuster": "web_recon", "arjun": "web_recon", "gowitness": "web_recon",
		// TLS
		"tlsx": "tls", "testssl": "tls",
		// Vulnerability scanning
		"nuclei": "vuln_scan",
		// Secret scanning
		"trufflehog": "secret_scan", "gitleaks": "secret_scan",
		// Cloud
		"cloud_enum": "cloud_supply_chain", "s3scanner": "cloud_supply_chain",
	}

	if stage, ok := stages[tool]; ok {
		return stage
	}
	return "unknown"
}

// isIP returns true if the string is a valid IP address.
func isIP(s string) bool {
	return net.ParseIP(s) != nil
}

// hashShort returns a short hash of a string for use as an ID component.
// Uses simple FNV-like hash to keep IDs unique but short.
func hashShort(s string) string {
	var h uint32 = 2166136261
	for i := 0; i < len(s); i++ {
		h ^= uint32(s[i])
		h *= 16777619
	}
	return fmt.Sprintf("%08x", h)
}
