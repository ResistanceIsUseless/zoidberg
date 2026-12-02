package channel

import (
	"strings"
	"testing"
	"time"

	"github.com/resistanceisuseless/autotron"
)

func TestCompactChainSummary_SubfinderCountsAndSamples(t *testing.T) {
	hosts := []string{
		"www.example.com", "api.example.com", "dev.example.com",
		"a.example.com", "b.example.com", "c.example.com",
		"d.example.com", "e.example.com", "admin.example.com",
		"staging.example.com",
	}
	stdout := strings.Join(hosts, "\n") + "\n"
	out := compactChainSummary(autotron.Result{
		Steps: []autotron.StepResult{
			{StepID: "subfinder", Tool: "subfinder", Duration: 3 * time.Second, Stdout: []byte(stdout)},
		},
	})
	if !strings.Contains(out, "10 subdomains discovered") {
		t.Fatalf("missing count: %s", out)
	}
	// Interesting tokens should bubble to the top sample list.
	for _, want := range []string{"api.example.com", "dev.example.com", "admin.example.com", "staging.example.com"} {
		if !strings.Contains(out, want) {
			t.Errorf("expected interesting host %q in samples: %s", want, out)
		}
	}
	// Must not dump raw stdout — assert that ALL hosts aren't echoed.
	if strings.Count(out, ".example.com") == 10 {
		t.Errorf("output dumped every host instead of sampling: %s", out)
	}
}

func TestCompactChainSummary_DnsxResolveStats(t *testing.T) {
	stdout := `{"host":"a.example.com","a":["1.2.3.4"]}
{"host":"b.example.com","a":["1.2.3.4","5.6.7.8"]}
{"host":"c.example.com"}
not json
`
	out := compactChainSummary(autotron.Result{
		Steps: []autotron.StepResult{
			{StepID: "dnsx", Tool: "dnsx", Duration: time.Second, Stdout: []byte(stdout)},
		},
	})
	if !strings.Contains(out, "2/3 resolved") {
		t.Fatalf("expected '2/3 resolved' in: %s", out)
	}
	if !strings.Contains(out, "2 unique IPs") {
		t.Fatalf("expected '2 unique IPs' in: %s", out)
	}
	if !strings.Contains(out, "1.2.3.4") || !strings.Contains(out, "5.6.7.8") {
		t.Fatalf("IPs missing from sample: %s", out)
	}
}

func TestCompactChainSummary_HttpxBucketsAndPrioritizesTech(t *testing.T) {
	stdout := `{"url":"https://a.example.com","status_code":200,"tech":["nginx","React"],"title":"Home"}
{"url":"https://b.example.com","status_code":301}
{"url":"https://c.example.com","status_code":404}
{"url":"https://d.example.com","status_code":500,"title":"Runtime Error"}
{"url":"https://e.example.com","status_code":200}
`
	out := compactChainSummary(autotron.Result{
		Steps: []autotron.StepResult{
			{StepID: "httpx", Tool: "httpx", Duration: 27 * time.Second, Stdout: []byte(stdout)},
		},
	})
	if !strings.Contains(out, "2xx=2") || !strings.Contains(out, "3xx=1") ||
		!strings.Contains(out, "4xx=1") || !strings.Contains(out, "5xx=1") {
		t.Fatalf("status buckets missing/wrong: %s", out)
	}
	// 2xx-with-tech must appear before 2xx-without-tech.
	techIdx := strings.Index(out, "tech=nginx")
	plainIdx := strings.Index(out, "https://e.example.com")
	if techIdx < 0 || plainIdx < 0 || techIdx > plainIdx {
		t.Fatalf("tech-bearing 2xx should sort first: %s", out)
	}
	// Must not contain raw JSONL keys.
	for _, leaked := range []string{`"content_length"`, `"knowledgebase"`, `"cdn_name"`} {
		if strings.Contains(out, leaked) {
			t.Errorf("raw JSONL leaked (%s): %s", leaked, out)
		}
	}
}

func TestCompactChainSummary_SkippedAndErrSteps(t *testing.T) {
	out := compactChainSummary(autotron.Result{
		Steps: []autotron.StepResult{
			{StepID: "skipme", Tool: "x", Skipped: true},
			{StepID: "boom", Tool: "y", ExitCode: 1, Stderr: []byte("connection refused\n")},
		},
	})
	if !strings.Contains(out, "_(skipped)_") {
		t.Fatalf("skipped step not rendered: %s", out)
	}
	if !strings.Contains(out, "exit 1") || !strings.Contains(out, "connection refused") {
		t.Fatalf("failed step stderr not shown: %s", out)
	}
}

func TestCompactChainSummary_FullChain_StaysCompact(t *testing.T) {
	// Pathological input: realistic-sized 50KB httpx JSONL must not
	// produce output anywhere near that size in the summary.
	var sb strings.Builder
	for i := 0; i < 200; i++ {
		sb.WriteString(`{"url":"https://h` + itoa(i) + `.example.com","status_code":200,"tech":["nginx"],"title":"Home"}` + "\n")
	}
	out := compactChainSummary(autotron.Result{
		Steps: []autotron.StepResult{
			{StepID: "httpx", Tool: "httpx", Duration: time.Second, Stdout: []byte(sb.String())},
		},
	})
	if len(out) > 2000 {
		t.Fatalf("compact summary too large for chat (%d bytes): %s", len(out), out)
	}
	if !strings.Contains(out, "200 live URLs") {
		t.Fatalf("count missing: %s", out)
	}
}
