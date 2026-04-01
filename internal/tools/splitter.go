// Package tools — splitter.go provides target fan-out for parallel execution.
//
// When a tool's manifest has splitting enabled, large targets (CIDRs, multi-URL
// lists) are decomposed into individual shards. Each shard runs as a separate
// subprocess with its own timeout, preventing single-process bottlenecks.
package tools

import (
	"encoding/binary"
	"fmt"
	"net"
	"strings"
)

// Shard represents a single split target that will run as its own subprocess.
type Shard struct {
	// Target is the individual target for this shard (IP, URL, host:port).
	Target string

	// Index is the shard's position in the split (0-based), for logging.
	Index int
}

// SplitTarget decomposes a target string into individual shards based on
// the manifest's splitting strategy. Returns nil if splitting is disabled,
// the target can't be split, or the target count is below MinTargets.
func SplitTarget(manifest *ToolManifest, target string) []Shard {
	if manifest.Splitting == nil || !manifest.Splitting.Enabled {
		return nil
	}

	target = strings.TrimSpace(target)
	if target == "" {
		return nil
	}

	var targets []string

	switch manifest.Splitting.Strategy {
	case "per_host":
		targets = expandPerHost(target)
	case "per_target":
		targets = expandPerTarget(target)
	default:
		return nil
	}

	minTargets := manifest.Splitting.MinTargets
	if minTargets <= 0 {
		minTargets = 4
	}
	if len(targets) < minTargets {
		return nil
	}

	shards := make([]Shard, len(targets))
	for i, t := range targets {
		shards[i] = Shard{Target: t, Index: i}
	}
	return shards
}

// ShardTimeout returns the timeout in seconds for each shard.
// Uses manifest.Splitting.ShardTimeout if set, otherwise min(tool_timeout/4, 300).
func ShardTimeout(manifest *ToolManifest) int {
	if manifest.Splitting != nil && manifest.Splitting.ShardTimeout > 0 {
		return manifest.Splitting.ShardTimeout
	}
	if manifest.Timeout <= 0 {
		return 300
	}
	t := manifest.Timeout / 4
	if t > 300 {
		t = 300
	}
	if t < 60 {
		t = 60
	}
	return t
}

// ShardMaxParallel returns the max concurrent shards for a tool.
func ShardMaxParallel(manifest *ToolManifest) int {
	if manifest.Splitting != nil && manifest.Splitting.MaxParallel > 0 {
		return manifest.Splitting.MaxParallel
	}
	return 8
}

// expandPerHost handles CIDR notation and IP ranges.
// "192.168.0.0/24" → 254 individual IPs (excludes network + broadcast).
// A bare IP or hostname passes through as a single entry.
func expandPerHost(target string) []string {
	// Check for CIDR notation.
	if strings.Contains(target, "/") {
		ips, err := expandCIDR(target)
		if err == nil && len(ips) > 0 {
			return ips
		}
		// Not a valid CIDR — might be a URL with a path. Fall through.
	}

	// Comma-separated hosts: "10.0.0.1,10.0.0.2,10.0.0.3"
	if strings.Contains(target, ",") {
		parts := strings.Split(target, ",")
		var hosts []string
		for _, p := range parts {
			p = strings.TrimSpace(p)
			if p != "" {
				hosts = append(hosts, p)
			}
		}
		if len(hosts) > 1 {
			return hosts
		}
	}

	// Space-separated hosts (nmap style): "10.0.0.1 10.0.0.2"
	if strings.Contains(target, " ") {
		parts := strings.Fields(target)
		if len(parts) > 1 {
			return parts
		}
	}

	// Single host — no split.
	return []string{target}
}

// expandPerTarget splits comma-separated, newline-separated, or space-separated
// targets. Used for URL and subdomain-based tools (nuclei, httpx, waybackurls,
// katana, dnsx, ffuf).
func expandPerTarget(target string) []string {
	// Newline-separated.
	if strings.Contains(target, "\n") {
		lines := strings.Split(target, "\n")
		var targets []string
		for _, l := range lines {
			l = strings.TrimSpace(l)
			if l != "" {
				targets = append(targets, l)
			}
		}
		if len(targets) > 1 {
			return targets
		}
	}

	// Comma-separated URLs/subdomains.
	if strings.Contains(target, ",") {
		parts := strings.Split(target, ",")
		var targets []string
		for _, p := range parts {
			p = strings.TrimSpace(p)
			if p != "" {
				targets = append(targets, p)
			}
		}
		if len(targets) > 1 {
			return targets
		}
	}

	// Space-separated URLs/subdomains.
	if strings.Contains(target, " ") {
		parts := strings.Fields(target)
		if len(parts) > 1 {
			return parts
		}
	}

	// Single target.
	return []string{target}
}

// expandCIDR expands a CIDR range into individual host IPs.
// Excludes network and broadcast addresses for ranges > /31.
// Refuses to expand anything larger than a /20 (4096 hosts) to prevent
// accidental memory blow-up.
func expandCIDR(cidr string) ([]string, error) {
	ip, ipNet, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, fmt.Errorf("invalid CIDR %q: %w", cidr, err)
	}

	// Calculate prefix size.
	ones, bits := ipNet.Mask.Size()
	if bits == 0 {
		return nil, fmt.Errorf("unsupported CIDR %q", cidr)
	}

	hostBits := bits - ones
	if hostBits > 12 { // /20 or larger
		return nil, fmt.Errorf("CIDR %q too large (%d hosts), max /20 supported", cidr, 1<<hostBits)
	}

	// For /32 (single host), return it directly.
	if hostBits == 0 {
		return []string{ip.String()}, nil
	}

	// For /31 (point-to-point), return both.
	if hostBits == 1 {
		var ips []string
		for ip := ipNet.IP.Mask(ipNet.Mask); ipNet.Contains(ip); incrementIP(ip) {
			ips = append(ips, ip.String())
		}
		return ips, nil
	}

	// Normal ranges: skip network address (first) and broadcast (last).
	var ips []string
	total := 1 << hostBits
	count := 0

	for ip := ipNet.IP.Mask(ipNet.Mask); ipNet.Contains(ip); incrementIP(ip) {
		count++
		// Skip network (first) and broadcast (last).
		if count == 1 || count == total {
			continue
		}
		ips = append(ips, ip.String())
	}

	return ips, nil
}

// incrementIP increments an IP address by one. Modifies in place.
func incrementIP(ip net.IP) {
	// Work on 4-byte representation for IPv4.
	ip4 := ip.To4()
	if ip4 != nil {
		val := binary.BigEndian.Uint32(ip4)
		val++
		binary.BigEndian.PutUint32(ip4, val)
		copy(ip, ip4)
		return
	}

	// IPv6: increment from the right.
	for i := len(ip) - 1; i >= 0; i-- {
		ip[i]++
		if ip[i] != 0 {
			break
		}
	}
}
