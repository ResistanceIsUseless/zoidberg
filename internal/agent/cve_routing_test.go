package agent

import (
	"testing"

	"github.com/ResistanceIsUseless/zoidberg/internal/store"
)

func TestExtractCVEsFromFindings(t *testing.T) {
	tests := []struct {
		name     string
		findings []store.Finding
		want     []string
	}{
		{
			name:     "no findings",
			findings: nil,
			want:     nil,
		},
		{
			name: "CVE in value",
			findings: []store.Finding{
				{Value: "CVE-2024-1234", EntityType: "vulnerability"},
			},
			want: []string{"CVE-2024-1234"},
		},
		{
			name: "CVE in metadata",
			findings: []store.Finding{
				{Value: "Apache 2.4.49", Metadata: `{"cve_id":"CVE-2021-41773"}`},
			},
			want: []string{"CVE-2021-41773"},
		},
		{
			name: "multiple CVEs deduplicated",
			findings: []store.Finding{
				{Value: "CVE-2024-1234 path traversal"},
				{Value: "CVE-2024-1234", Metadata: `{"note":"same CVE"}`},
				{Value: "CVE-2024-5678 RCE"},
			},
			want: []string{"CVE-2024-1234", "CVE-2024-5678"},
		},
		{
			name: "CVE embedded in longer text",
			findings: []store.Finding{
				{Value: "nginx 1.21.0 vulnerable to CVE-2021-23017 and CVE-2022-41741"},
			},
			want: []string{"CVE-2021-23017", "CVE-2022-41741"},
		},
		{
			name: "no CVEs present",
			findings: []store.Finding{
				{Value: "open port 443", EntityType: "port"},
				{Value: "Apache/2.4.49", EntityType: "technology"},
			},
			want: nil,
		},
		{
			name: "case normalization",
			findings: []store.Finding{
				{Value: "cve-2024-9999"},
			},
			want: []string{"CVE-2024-9999"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := extractCVEsFromFindings(tt.findings)
			if len(got) != len(tt.want) {
				t.Fatalf("got %d CVEs, want %d: %v vs %v", len(got), len(tt.want), got, tt.want)
			}
			for i, cve := range got {
				if cve != tt.want[i] {
					t.Errorf("CVE[%d] = %q, want %q", i, cve, tt.want[i])
				}
			}
		})
	}
}
