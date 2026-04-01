package tools

import (
	"testing"
)

// ── SplitTarget tests ──────────────────────────────────────────────────────

func TestSplitTarget_NilSplitting(t *testing.T) {
	m := &ToolManifest{Name: "nmap"}
	shards := SplitTarget(m, "192.168.0.0/24")
	if shards != nil {
		t.Errorf("expected nil shards for manifest without splitting config, got %d", len(shards))
	}
}

func TestSplitTarget_Disabled(t *testing.T) {
	m := &ToolManifest{
		Name:      "nmap",
		Splitting: &SplittingConfig{Enabled: false, Strategy: "per_host"},
	}
	shards := SplitTarget(m, "192.168.0.0/24")
	if shards != nil {
		t.Errorf("expected nil shards when splitting disabled, got %d", len(shards))
	}
}

func TestSplitTarget_CIDR24(t *testing.T) {
	m := &ToolManifest{
		Name:      "nmap",
		Splitting: &SplittingConfig{Enabled: true, Strategy: "per_host", MinTargets: 4},
	}
	shards := SplitTarget(m, "192.168.1.0/24")
	if shards == nil {
		t.Fatal("expected shards for /24, got nil")
	}
	// /24 = 256 addresses, minus network + broadcast = 254 hosts.
	if len(shards) != 254 {
		t.Errorf("expected 254 shards for /24, got %d", len(shards))
	}
	// Check first and last.
	if shards[0].Target != "192.168.1.1" {
		t.Errorf("first shard target = %q, want 192.168.1.1", shards[0].Target)
	}
	if shards[253].Target != "192.168.1.254" {
		t.Errorf("last shard target = %q, want 192.168.1.254", shards[253].Target)
	}
}

func TestSplitTarget_CIDR28(t *testing.T) {
	m := &ToolManifest{
		Name:      "nmap",
		Splitting: &SplittingConfig{Enabled: true, Strategy: "per_host", MinTargets: 4},
	}
	shards := SplitTarget(m, "10.0.0.0/28")
	if shards == nil {
		t.Fatal("expected shards for /28, got nil")
	}
	// /28 = 16 addresses, minus network + broadcast = 14 hosts.
	if len(shards) != 14 {
		t.Errorf("expected 14 shards for /28, got %d", len(shards))
	}
}

func TestSplitTarget_CIDR32_NoSplit(t *testing.T) {
	m := &ToolManifest{
		Name:      "nmap",
		Splitting: &SplittingConfig{Enabled: true, Strategy: "per_host", MinTargets: 4},
	}
	// /32 = single host → only 1 target → below MinTargets (4).
	shards := SplitTarget(m, "192.168.1.5/32")
	if shards != nil {
		t.Errorf("expected nil for /32 (below min_targets), got %d shards", len(shards))
	}
}

func TestSplitTarget_BelowMinTargets(t *testing.T) {
	m := &ToolManifest{
		Name:      "nmap",
		Splitting: &SplittingConfig{Enabled: true, Strategy: "per_host", MinTargets: 4},
	}
	// /30 = 4 addresses, minus network + broadcast = 2 hosts → below 4.
	shards := SplitTarget(m, "10.0.0.0/30")
	if shards != nil {
		t.Errorf("expected nil for /30 (2 hosts < min_targets=4), got %d shards", len(shards))
	}
}

func TestSplitTarget_CommaSeparatedHosts(t *testing.T) {
	m := &ToolManifest{
		Name:      "nmap",
		Splitting: &SplittingConfig{Enabled: true, Strategy: "per_host", MinTargets: 2},
	}
	shards := SplitTarget(m, "10.0.0.1,10.0.0.2,10.0.0.3,10.0.0.4")
	if shards == nil {
		t.Fatal("expected shards for comma-separated hosts, got nil")
	}
	if len(shards) != 4 {
		t.Errorf("expected 4 shards, got %d", len(shards))
	}
	if shards[0].Target != "10.0.0.1" {
		t.Errorf("first shard = %q, want 10.0.0.1", shards[0].Target)
	}
}

func TestSplitTarget_PerTarget_URLs(t *testing.T) {
	m := &ToolManifest{
		Name:      "nuclei",
		Splitting: &SplittingConfig{Enabled: true, Strategy: "per_target", MinTargets: 2},
	}
	target := "http://a.com,http://b.com,http://c.com,http://d.com,http://e.com"
	shards := SplitTarget(m, target)
	if shards == nil {
		t.Fatal("expected shards for comma-separated URLs, got nil")
	}
	if len(shards) != 5 {
		t.Errorf("expected 5 shards, got %d", len(shards))
	}
}

func TestSplitTarget_PerTarget_NewlineSeparated(t *testing.T) {
	m := &ToolManifest{
		Name:      "nuclei",
		Splitting: &SplittingConfig{Enabled: true, Strategy: "per_target", MinTargets: 2},
	}
	target := "http://a.com\nhttp://b.com\nhttp://c.com\nhttp://d.com"
	shards := SplitTarget(m, target)
	if shards == nil {
		t.Fatal("expected shards for newline-separated URLs, got nil")
	}
	if len(shards) != 4 {
		t.Errorf("expected 4 shards, got %d", len(shards))
	}
}

func TestSplitTarget_SingleTarget_NoSplit(t *testing.T) {
	m := &ToolManifest{
		Name:      "nmap",
		Splitting: &SplittingConfig{Enabled: true, Strategy: "per_host", MinTargets: 4},
	}
	shards := SplitTarget(m, "192.168.1.5")
	if shards != nil {
		t.Errorf("expected nil for single host, got %d shards", len(shards))
	}
}

func TestSplitTarget_EmptyTarget(t *testing.T) {
	m := &ToolManifest{
		Name:      "nmap",
		Splitting: &SplittingConfig{Enabled: true, Strategy: "per_host"},
	}
	shards := SplitTarget(m, "")
	if shards != nil {
		t.Errorf("expected nil for empty target, got %d shards", len(shards))
	}
}

func TestSplitTarget_CIDRTooLarge(t *testing.T) {
	m := &ToolManifest{
		Name:      "nmap",
		Splitting: &SplittingConfig{Enabled: true, Strategy: "per_host", MinTargets: 2},
	}
	// /16 = 65536 hosts → above /20 limit.
	shards := SplitTarget(m, "10.0.0.0/16")
	if shards != nil {
		t.Errorf("expected nil for /16 (too large), got %d shards", len(shards))
	}
}

// ── ShardTimeout tests ─────────────────────────────────────────────────────

func TestShardTimeout_Explicit(t *testing.T) {
	m := &ToolManifest{
		Timeout:   1800,
		Splitting: &SplittingConfig{ShardTimeout: 120},
	}
	if got := ShardTimeout(m); got != 120 {
		t.Errorf("ShardTimeout = %d, want 120", got)
	}
}

func TestShardTimeout_Computed(t *testing.T) {
	m := &ToolManifest{
		Timeout:   1800,
		Splitting: &SplittingConfig{},
	}
	// 1800/4 = 450, capped at 300.
	if got := ShardTimeout(m); got != 300 {
		t.Errorf("ShardTimeout = %d, want 300", got)
	}
}

func TestShardTimeout_ShortTool(t *testing.T) {
	m := &ToolManifest{
		Timeout:   120,
		Splitting: &SplittingConfig{},
	}
	// 120/4 = 30, floored at 60.
	if got := ShardTimeout(m); got != 60 {
		t.Errorf("ShardTimeout = %d, want 60", got)
	}
}

func TestShardTimeout_ZeroTimeout(t *testing.T) {
	m := &ToolManifest{
		Timeout:   0,
		Splitting: &SplittingConfig{},
	}
	if got := ShardTimeout(m); got != 300 {
		t.Errorf("ShardTimeout = %d, want 300 (default)", got)
	}
}

// ── ShardMaxParallel tests ─────────────────────────────────────────────────

func TestShardMaxParallel_Explicit(t *testing.T) {
	m := &ToolManifest{
		Splitting: &SplittingConfig{MaxParallel: 16},
	}
	if got := ShardMaxParallel(m); got != 16 {
		t.Errorf("ShardMaxParallel = %d, want 16", got)
	}
}

func TestShardMaxParallel_Default(t *testing.T) {
	m := &ToolManifest{
		Splitting: &SplittingConfig{},
	}
	if got := ShardMaxParallel(m); got != 8 {
		t.Errorf("ShardMaxParallel = %d, want 8 (default)", got)
	}
}

// ── CIDR expansion edge cases ──────────────────────────────────────────────

func TestExpandCIDR_InvalidNotation(t *testing.T) {
	m := &ToolManifest{
		Name:      "nmap",
		Splitting: &SplittingConfig{Enabled: true, Strategy: "per_host", MinTargets: 2},
	}
	// "example.com/path" has a "/" but is not a valid CIDR. Should not panic.
	shards := SplitTarget(m, "example.com/path")
	if shards != nil {
		t.Errorf("expected nil for non-CIDR path, got %d shards", len(shards))
	}
}

func TestSplitTarget_ShardIndices(t *testing.T) {
	m := &ToolManifest{
		Name:      "nmap",
		Splitting: &SplittingConfig{Enabled: true, Strategy: "per_host", MinTargets: 2},
	}
	shards := SplitTarget(m, "10.0.0.1,10.0.0.2,10.0.0.3,10.0.0.4")
	if shards == nil {
		t.Fatal("expected shards")
	}
	for i, s := range shards {
		if s.Index != i {
			t.Errorf("shard %d has Index=%d", i, s.Index)
		}
	}
}

// ── per_target space-separated tests ───────────────────────────────────────

func TestSplitTarget_PerTarget_SpaceSeparatedDomains(t *testing.T) {
	m := &ToolManifest{
		Name:      "waybackurls",
		Splitting: &SplittingConfig{Enabled: true, Strategy: "per_target", MinTargets: 2},
	}
	shards := SplitTarget(m, "api.example.com admin.example.com dev.example.com")
	if shards == nil {
		t.Fatal("expected shards for space-separated subdomains, got nil")
	}
	if len(shards) != 3 {
		t.Errorf("expected 3 shards, got %d", len(shards))
	}
	if shards[0].Target != "api.example.com" {
		t.Errorf("first shard = %q, want api.example.com", shards[0].Target)
	}
	if shards[2].Target != "dev.example.com" {
		t.Errorf("third shard = %q, want dev.example.com", shards[2].Target)
	}
}

func TestSplitTarget_PerTarget_URLsWithPorts(t *testing.T) {
	m := &ToolManifest{
		Name:      "ffuf",
		Splitting: &SplittingConfig{Enabled: true, Strategy: "per_target", MinTargets: 2},
	}
	// Comma-separated URLs with ports — colons in URLs must not break splitting.
	target := "http://192.168.0.1:80,http://192.168.0.1:443,http://192.168.0.1:8080"
	shards := SplitTarget(m, target)
	if shards == nil {
		t.Fatal("expected shards for comma-separated URLs with ports, got nil")
	}
	if len(shards) != 3 {
		t.Errorf("expected 3 shards, got %d", len(shards))
	}
	if shards[0].Target != "http://192.168.0.1:80" {
		t.Errorf("shard[0] = %q, want http://192.168.0.1:80", shards[0].Target)
	}
	if shards[2].Target != "http://192.168.0.1:8080" {
		t.Errorf("shard[2] = %q, want http://192.168.0.1:8080", shards[2].Target)
	}
}

func TestSplitTarget_PerTarget_SpaceSeparatedURLs(t *testing.T) {
	m := &ToolManifest{
		Name:      "katana",
		Splitting: &SplittingConfig{Enabled: true, Strategy: "per_target", MinTargets: 2},
	}
	target := "https://app.example.com https://api.example.com https://admin.example.com"
	shards := SplitTarget(m, target)
	if shards == nil {
		t.Fatal("expected shards for space-separated URLs, got nil")
	}
	if len(shards) != 3 {
		t.Errorf("expected 3 shards, got %d", len(shards))
	}
}

func TestSplitTarget_PerTarget_SingleDomain_NoSplit(t *testing.T) {
	m := &ToolManifest{
		Name:      "waybackurls",
		Splitting: &SplittingConfig{Enabled: true, Strategy: "per_target", MinTargets: 3},
	}
	shards := SplitTarget(m, "example.com")
	if shards != nil {
		t.Errorf("expected nil for single domain, got %d shards", len(shards))
	}
}
