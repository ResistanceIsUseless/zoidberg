package channel

// chain_compact.go: deterministic, non-LLM chain-result summarization
// for chat channels. Used as the fallback when summarizeChainResult
// returns empty (no LLM router, timeout, empty content). Replaces the
// previous fallback to autotron.FormatMarkdown which dumped raw step
// stdout — fine for an audit log, terrible in Discord/Slack where a
// 50 KB httpx JSONL blob becomes 25+ message chunks.
//
// Design rules:
//   - Pure: no I/O, no LLM calls, no global state. Easy to unit-test
//     against fixture step results.
//   - Per-tool aware: knows the output shapes of subfinder (plain
//     hostlist), dnsx (JSONL with `a`/`cname`), httpx (JSONL with
//     `url`/`status_code`/`tech`). Unknown step IDs fall through to
//     a generic "N bytes" line.
//   - Sample, don't list: ≤10 representative items per step.
//   - Status grouping: httpx urls bucketed by 2xx/3xx/4xx/5xx so the
//     operator sees signal density at a glance.

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/resistanceisuseless/autotron"
)

// compactSamples is the upper bound on sample items shown per step
// (e.g. "5 of 247 subdomains shown"). Picked so a 5-step chain stays
// well under Discord's 2000-char limit per message even before
// splitMarkdown chunking.
const compactSamples = 8

// compactChainSummary renders a deterministic, operator-friendly
// summary of an autotron chain result. Never returns an error — for
// unknown step shapes it falls back to a byte-count line.
func compactChainSummary(result autotron.Result) string {
	var b strings.Builder
	for i, step := range result.Steps {
		if i > 0 {
			b.WriteString("\n")
		}
		renderStep(&b, step)
	}
	return strings.TrimRight(b.String(), "\n")
}

func renderStep(b *strings.Builder, step autotron.StepResult) {
	statusEmoji := "ok"
	if step.Skipped {
		fmt.Fprintf(b, "**%s** _(skipped)_\n", step.StepID)
		return
	}
	if step.Err != nil {
		statusEmoji = "err"
	} else if step.ExitCode != 0 {
		statusEmoji = fmt.Sprintf("exit %d", step.ExitCode)
	}
	fmt.Fprintf(b, "**%s** (%s, %s)\n", step.StepID, statusEmoji, step.Duration.Round(100_000_000)) // 100ms

	if step.Err != nil {
		fmt.Fprintf(b, "  runner error: %v\n", step.Err)
	}

	switch step.StepID {
	case "subfinder":
		renderSubfinder(b, step.Stdout)
	case "dnsx":
		renderDnsx(b, step.Stdout)
	case "httpx":
		renderHttpx(b, step.Stdout)
	default:
		renderGeneric(b, step.Stdout, step.Stderr)
	}
}

// renderSubfinder treats stdout as one host per line. Counts unique
// hosts and shows up to compactSamples — preferring hosts with
// "interesting" tokens (dev/stage/api/admin/auth/internal) so the
// sample skews informative.
func renderSubfinder(b *strings.Builder, stdout []byte) {
	hosts := splitNonEmpty(string(stdout))
	uniq := dedupStable(hosts)
	fmt.Fprintf(b, "  %d subdomains discovered\n", len(uniq))
	if len(uniq) == 0 {
		return
	}
	samples := pickInteresting(uniq, compactSamples)
	for _, h := range samples {
		fmt.Fprintf(b, "    - %s\n", h)
	}
	if len(uniq) > len(samples) {
		fmt.Fprintf(b, "    _… %d more_\n", len(uniq)-len(samples))
	}
}

// renderDnsx parses JSONL with `host` + `a` arrays. Reports resolved
// vs unresolved counts and surfaces unique resolved IPs.
func renderDnsx(b *strings.Builder, stdout []byte) {
	type dnsRow struct {
		Host string   `json:"host"`
		A    []string `json:"a"`
	}
	var rows []dnsRow
	for _, ln := range splitNonEmpty(string(stdout)) {
		if !strings.HasPrefix(ln, "{") {
			continue
		}
		var r dnsRow
		if json.Unmarshal([]byte(ln), &r) == nil {
			rows = append(rows, r)
		}
	}
	resolved := 0
	ipSet := map[string]struct{}{}
	for _, r := range rows {
		if len(r.A) > 0 {
			resolved++
			for _, ip := range r.A {
				ipSet[ip] = struct{}{}
			}
		}
	}
	fmt.Fprintf(b, "  %d/%d resolved · %d unique IPs\n", resolved, len(rows), len(ipSet))
	if len(ipSet) > 0 {
		ips := make([]string, 0, len(ipSet))
		for ip := range ipSet {
			ips = append(ips, ip)
		}
		sort.Strings(ips)
		if len(ips) > compactSamples {
			ips = ips[:compactSamples]
		}
		fmt.Fprintf(b, "    IPs: %s\n", strings.Join(ips, ", "))
	}
}

// renderHttpx parses JSONL with url/status_code/tech/title. Buckets
// by status class and surfaces a sample list of 2xx URLs with their
// detected tech stack — the highest-signal items for follow-up.
func renderHttpx(b *strings.Builder, stdout []byte) {
	type httpRow struct {
		URL    string   `json:"url"`
		Status int      `json:"status_code"`
		Title  string   `json:"title"`
		Tech   []string `json:"tech"`
	}
	var rows []httpRow
	buckets := map[string]int{}
	for _, ln := range splitNonEmpty(string(stdout)) {
		if !strings.HasPrefix(ln, "{") {
			continue
		}
		var r httpRow
		if json.Unmarshal([]byte(ln), &r) != nil {
			continue
		}
		rows = append(rows, r)
		switch {
		case r.Status >= 200 && r.Status < 300:
			buckets["2xx"]++
		case r.Status >= 300 && r.Status < 400:
			buckets["3xx"]++
		case r.Status >= 400 && r.Status < 500:
			buckets["4xx"]++
		case r.Status >= 500:
			buckets["5xx"]++
		default:
			buckets["other"]++
		}
	}
	fmt.Fprintf(b, "  %d live URLs (2xx=%d 3xx=%d 4xx=%d 5xx=%d)\n",
		len(rows), buckets["2xx"], buckets["3xx"], buckets["4xx"], buckets["5xx"])

	// Sample the 2xx urls first (most actionable), then 5xx (often
	// misconfig signal), avoiding redirect noise.
	score := func(r httpRow) int {
		switch {
		case r.Status >= 200 && r.Status < 300 && len(r.Tech) > 0:
			return 0 // best
		case r.Status >= 200 && r.Status < 300:
			return 1
		case r.Status >= 500:
			return 2
		case r.Status >= 400:
			return 3
		default:
			return 4
		}
	}
	sort.SliceStable(rows, func(i, j int) bool { return score(rows[i]) < score(rows[j]) })
	limit := compactSamples
	if len(rows) < limit {
		limit = len(rows)
	}
	for _, r := range rows[:limit] {
		var tail string
		if len(r.Tech) > 0 {
			tail += "  tech=" + strings.Join(r.Tech, ",")
		}
		if r.Title != "" {
			tail += fmt.Sprintf("  \"%s\"", truncateString(r.Title, 60))
		}
		fmt.Fprintf(b, "    [%d] %s%s\n", r.Status, r.URL, tail)
	}
	if len(rows) > limit {
		fmt.Fprintf(b, "    _… %d more_\n", len(rows)-limit)
	}
}

// renderGeneric is the catch-all for steps we don't have a parser
// for. Shows byte counts so the operator knows whether the step
// produced anything, plus the first line of stderr if it looks like
// an error.
func renderGeneric(b *strings.Builder, stdout, stderr []byte) {
	fmt.Fprintf(b, "  %d bytes stdout, %d bytes stderr\n", len(stdout), len(stderr))
	if len(stderr) > 0 {
		first := strings.SplitN(strings.TrimSpace(string(stderr)), "\n", 2)[0]
		if first != "" {
			fmt.Fprintf(b, "  stderr: %s\n", truncateString(first, 160))
		}
	}
}

// splitNonEmpty splits on newlines and drops blank lines and the
// trailing-blank-line artifact of every Unix tool's stdout.
func splitNonEmpty(s string) []string {
	out := make([]string, 0)
	for _, ln := range strings.Split(s, "\n") {
		if ln = strings.TrimSpace(ln); ln != "" {
			out = append(out, ln)
		}
	}
	return out
}

// dedupStable preserves first-seen order — important so the
// "interesting tokens" picker has a stable result.
func dedupStable(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

// interestingTokens flag hostnames that imply non-prod / internal /
// API surface — high-signal for follow-up. Anything matching one of
// these tokens gets priority in the sample.
var interestingTokens = []string{
	"dev", "stage", "staging", "qa", "test", "internal", "intra",
	"admin", "api", "auth", "vpn", "jenkins", "k8s", "kube",
	"jira", "confluence", "git", "gitlab", "github",
}

// pickInteresting returns up to n items, preferring those containing
// any token in interestingTokens. Falls back to the natural order
// after the interesting set is exhausted.
func pickInteresting(hosts []string, n int) []string {
	if len(hosts) <= n {
		return hosts
	}
	interesting := make([]string, 0, n)
	for _, h := range hosts {
		if len(interesting) == n {
			break
		}
		hl := strings.ToLower(h)
		for _, tok := range interestingTokens {
			if strings.Contains(hl, tok) {
				interesting = append(interesting, h)
				break
			}
		}
	}
	if len(interesting) >= n {
		return interesting[:n]
	}
	// Fill remaining slots with the first non-overlapping hosts.
	seen := map[string]struct{}{}
	for _, h := range interesting {
		seen[h] = struct{}{}
	}
	for _, h := range hosts {
		if len(interesting) == n {
			break
		}
		if _, dup := seen[h]; dup {
			continue
		}
		interesting = append(interesting, h)
		seen[h] = struct{}{}
	}
	return interesting
}
