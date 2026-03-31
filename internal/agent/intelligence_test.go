package agent

import (
	"strings"
	"testing"
	"time"

	"github.com/ResistanceIsUseless/zoidberg/internal/tools"
)

// --- Output Type Mapping ---

func TestGetOutputType(t *testing.T) {
	tests := []struct {
		name     string
		manifest tools.ToolManifest
		want     string
	}{
		{
			name:     "port scan by tags",
			manifest: tools.ToolManifest{Name: "nmap", Tags: []string{"ports"}, Produces: []string{"port", "service"}},
			want:     "port_scan",
		},
		{
			name:     "port scan by produces only — no match without tags",
			manifest: tools.ToolManifest{Name: "masscan", Produces: []string{"port"}},
			want:     "", // rules require at least one tag match when anyTag is specified
		},
		{
			name:     "web crawl by tags",
			manifest: tools.ToolManifest{Name: "katana", Tags: []string{"crawl"}, Produces: []string{"endpoint"}},
			want:     "web_crawl",
		},
		{
			name:     "web crawl historical tag",
			manifest: tools.ToolManifest{Name: "waybackurls", Tags: []string{"historical"}, Produces: []string{"endpoint"}},
			want:     "web_crawl",
		},
		{
			name:     "dns by tags",
			manifest: tools.ToolManifest{Name: "subfinder", Tags: []string{"dns"}, Produces: []string{"domain"}},
			want:     "dns_resolve",
		},
		{
			name:     "vuln scan",
			manifest: tools.ToolManifest{Name: "nuclei", Tags: []string{"vuln"}, Produces: []string{"vulnerability"}},
			want:     "vuln_scan",
		},
		{
			name:     "source analysis",
			manifest: tools.ToolManifest{Name: "trufflehog", Tags: []string{"code"}, Produces: []string{"secret"}},
			want:     "source_analysis",
		},
		{
			name:     "fuzz",
			manifest: tools.ToolManifest{Name: "ffuf", Tags: []string{"fuzz"}},
			want:     "fuzz",
		},
		{
			name:     "http response",
			manifest: tools.ToolManifest{Name: "httpx", Tags: []string{"http"}, Produces: []string{"technology"}},
			want:     "http_response",
		},
		{
			name:     "web screenshot",
			manifest: tools.ToolManifest{Name: "gowitness", Tags: []string{"visual"}, Produces: []string{"screenshot"}},
			want:     "web_screenshot",
		},
		{
			name:     "no match",
			manifest: tools.ToolManifest{Name: "unknown", Tags: []string{"misc"}},
			want:     "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := getOutputType(&tt.manifest)
			if got != tt.want {
				t.Errorf("getOutputType(%q) = %q, want %q", tt.manifest.Name, got, tt.want)
			}
		})
	}
}

func TestGetOutputType_FirstMatchWins(t *testing.T) {
	// A tool with both "fuzz" tag and "vulnerability" produces should match "fuzz"
	// because fuzz rule comes first in the rules list.
	m := tools.ToolManifest{
		Name:     "multitool",
		Tags:     []string{"fuzz", "vuln"},
		Produces: []string{"vulnerability"},
	}
	got := getOutputType(&m)
	if got != "fuzz" {
		t.Errorf("expected fuzz (first match wins), got %q", got)
	}
}

func TestSetFromSlice(t *testing.T) {
	s := setFromSlice([]string{"a", "b", "c", "a"})
	if len(s) != 3 {
		t.Errorf("set length = %d, want 3", len(s))
	}
	if !s["a"] || !s["b"] || !s["c"] {
		t.Error("set missing expected keys")
	}
	if s["d"] {
		t.Error("set should not contain 'd'")
	}
}

// --- AgentMemory ---

func TestAgentMemory_Snapshot(t *testing.T) {
	m := NewAgentMemory(8)

	m.ToolHistory = append(m.ToolHistory, ToolHistoryEntry{
		Turn: 1, Tool: "nmap", Findings: 5, Duration: 3 * time.Second,
	})
	m.ToolHistory = append(m.ToolHistory, ToolHistoryEntry{
		Turn: 2, Tool: "nuclei", Error: "timeout", Duration: 30 * time.Second,
	})
	m.Signals = append(m.Signals, Signal{
		SignalType: "open_port", Value: "3306", Priority: 2, Confidence: "high",
	})
	m.Findings = append(m.Findings, "MySQL exposed on 3306")

	snap := m.Snapshot()
	if !strings.Contains(snap, "nmap") {
		t.Error("snapshot should contain nmap")
	}
	if !strings.Contains(snap, "5 findings") {
		t.Error("snapshot should contain '5 findings'")
	}
	if !strings.Contains(snap, "ERROR: timeout") {
		t.Error("snapshot should contain error")
	}
	if !strings.Contains(snap, "open_port") {
		t.Error("snapshot should contain signal type")
	}
	if !strings.Contains(snap, "MySQL exposed") {
		t.Error("snapshot should contain finding")
	}
}

func TestAgentMemory_Snapshot_Empty(t *testing.T) {
	m := NewAgentMemory(8)
	snap := m.Snapshot()
	if snap != "" {
		t.Errorf("empty memory snapshot should be empty, got %q", snap)
	}
}

func TestAgentMemory_Compact(t *testing.T) {
	m := NewAgentMemory(3) // compact after 3 entries

	// Add 6 entries — should compact the first 3.
	for i := 1; i <= 6; i++ {
		m.ToolHistory = append(m.ToolHistory, ToolHistoryEntry{
			Turn:     i,
			Tool:     "nmap",
			Findings: i,
			Duration: time.Duration(i) * time.Second,
		})
	}

	summary := m.Compact()
	if summary == "" {
		t.Error("Compact should return summary of removed entries")
	}
	if !strings.Contains(summary, "compacted 3 turns") {
		t.Errorf("summary should mention compacted turns, got %q", summary)
	}

	// Should keep only the last 3.
	if len(m.ToolHistory) != 3 {
		t.Errorf("after compact, history = %d, want 3", len(m.ToolHistory))
	}
	if m.ToolHistory[0].Turn != 4 {
		t.Errorf("first remaining turn = %d, want 4", m.ToolHistory[0].Turn)
	}

	// Summary should be prepended to decisions.
	if len(m.Decisions) == 0 || !strings.Contains(m.Decisions[0], "compacted") {
		t.Error("compaction summary should be in decisions")
	}
}

func TestAgentMemory_Compact_NothingToCompact(t *testing.T) {
	m := NewAgentMemory(8)
	m.ToolHistory = append(m.ToolHistory, ToolHistoryEntry{Turn: 1, Tool: "nmap"})

	summary := m.Compact()
	if summary != "" {
		t.Errorf("compact with few entries should return empty, got %q", summary)
	}
}

func TestAgentMemory_Compact_PrunesSignals(t *testing.T) {
	m := NewAgentMemory(2)

	// Add enough history to trigger compaction.
	for i := 0; i < 5; i++ {
		m.ToolHistory = append(m.ToolHistory, ToolHistoryEntry{Turn: i, Tool: "x"})
	}

	// Add 15 signals of varying priority.
	for i := 0; i < 15; i++ {
		p := (i % 4) + 1
		m.Signals = append(m.Signals, Signal{Priority: p, SignalType: "test", Value: "x"})
	}

	m.Compact()

	// After compaction, only P1 and P2 signals should remain.
	for _, s := range m.Signals {
		if s.Priority > 2 {
			t.Errorf("signal with priority %d should have been pruned", s.Priority)
		}
	}
}

func TestAgentMemory_RecentRuns(t *testing.T) {
	m := NewAgentMemory(8)
	m.ToolHistory = append(m.ToolHistory,
		ToolHistoryEntry{Tool: "nmap", Findings: 5},
		ToolHistoryEntry{Tool: "nuclei", Findings: 0, Error: "timeout"},
	)

	runs := m.RecentRuns()
	if len(runs) != 2 {
		t.Fatalf("RecentRuns = %d, want 2", len(runs))
	}
	if runs[0].Tool != "nmap" || runs[0].Findings != 5 || runs[0].ExitCode != 0 {
		t.Errorf("run 0: %+v", runs[0])
	}
	if runs[1].Tool != "nuclei" || runs[1].ExitCode != 1 {
		t.Errorf("run 1 should have exit code 1: %+v", runs[1])
	}
}

func TestAgentMemory_Default_CompactAfter(t *testing.T) {
	m := NewAgentMemory(0) // 0 should default to 8
	if m.CompactAfter != 8 {
		t.Errorf("CompactAfter = %d, want 8 (default)", m.CompactAfter)
	}
}

// --- allChainTypes (reactive gap helper) ---

func TestAllChainTypes(t *testing.T) {
	// Domain target in recon mode should include standard chain types.
	types := allChainTypes("recon", "example.com")

	expected := []string{"domain", "ip", "port", "service", "endpoint", "technology", "vulnerability"}
	for _, e := range expected {
		if !types[e] {
			t.Errorf("allChainTypes missing %q for domain/recon", e)
		}
	}

	// A signal-derived type should NOT be in chains.
	if types["source_exposure"] {
		t.Error("source_exposure should NOT be in chain types")
	}
}

func TestAllChainTypes_Pentest(t *testing.T) {
	types := allChainTypes("pentest", "10.0.0.1")

	// Pentest IP chain should include credential and access_vector.
	if !types["credential"] {
		t.Error("pentest chain should include credential")
	}
	if !types["access_vector"] {
		t.Error("pentest chain should include access_vector")
	}
}
