// Package preflight builds an initial loot roster by running
// autotron's recon-basic chain against the engagement target and
// translating subfinder + httpx output into agentstate seed records.
//
// The seed JSONL is then mounted into fieldkit-mcp at startup via the
// FIELDKIT_LOOT_SEED env var, so the very first `loot_list` the agent
// calls in phase=recon returns subdomains and live URLs instead of
// being empty. The reference xbow-clone NDJSON shows this collapses
// 10-15 wasted recon-phase tool calls down to 2-3.
//
// The package is intentionally small (~250 LOC) and does NOT depend on
// fieldkit-mcp — it writes a JSONL file and lets the MCP server pick
// it up. Decoupling keeps zoidberg's import graph clean and lets
// preflight run even when fieldkit-mcp isn't installed (the seed file
// is just unused).
package preflight

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/ResistanceIsUseless/zoidberg/pkg/audit"
	pkgscope "github.com/ResistanceIsUseless/zoidberg/pkg/scope"
	"github.com/resistanceisuseless/autotron"
)

// Config bundles the inputs for Run.
type Config struct {
	// Target is the engagement target (domain/host/URL). Required.
	Target string
	// ScopePath is an optional engagement scope file. When empty,
	// preflight uses pkgscope.FromTarget(target) as an ad-hoc scope —
	// recon-basic's steps are passive so this is safe.
	ScopePath string
	// ChainPath points at the recon-basic.yaml (or compatible) chain.
	// Required; callers resolve via cmd/zoidberg/resolve.go helpers.
	ChainPath string
	// SeedPath is where the loot-seed JSONL is written. Required;
	// fieldkit-mcp reads this via FIELDKIT_LOOT_SEED.
	SeedPath string
	// AuditDir is forwarded to autotron so chain runs hash-chain into
	// the same audit log as the LLM phase. Optional.
	AuditDir string
	// Logger receives structured progress lines. Defaults to slog.Default().
	Logger *slog.Logger
	// Timeout caps the overall preflight wallclock. Defaults to 6 min,
	// matching the sum of recon-basic's per-step timeouts plus slack.
	Timeout time.Duration
}

// Summary describes what preflight discovered. Returned to the caller
// so it can be surfaced in the chat-mode transcript before the LLM
// agent kicks off.
type Summary struct {
	Target      string        `json:"target"`
	Subdomains  int           `json:"subdomains"`
	LiveURLs    int           `json:"live_urls"`
	LootRecords int           `json:"loot_records"`
	SeedPath    string        `json:"seed_path"`
	Elapsed     time.Duration `json:"elapsed"`
	// ChainName/StepCount preserved for audit visibility.
	ChainName string `json:"chain_name"`
	StepCount int    `json:"step_count"`
	// StepTimings is the per-step breakdown — populated from
	// autotron's StepResult.Duration. Used to diagnose chain
	// bottlenecks (e.g. subfinder hanging on cold API keys vs httpx
	// holding the wallclock). Order matches chain execution order.
	StepTimings []StepTiming `json:"step_timings,omitempty"`
}

// StepTiming captures one chain step's resource cost.
type StepTiming struct {
	StepID   string        `json:"step_id"`
	Tool     string        `json:"tool"`
	Duration time.Duration `json:"duration"`
	BytesOut int           `json:"bytes_out"`
	ExitCode int           `json:"exit_code"`
	Skipped  bool          `json:"skipped,omitempty"`
	Err      string        `json:"err,omitempty"`
}

const defaultTimeout = 6 * time.Minute

// Run executes the configured recon chain and writes a loot-seed
// JSONL file. Returns a Summary with counts and a non-nil error only
// for unrecoverable failures (chain load, scope load, write
// permission). A chain-step failure (subfinder missing, dnsx
// timeout) is logged but does not fail Run — partial loot is better
// than no loot.
func Run(ctx context.Context, c Config) (Summary, error) {
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
	if strings.TrimSpace(c.Target) == "" {
		return Summary{}, fmt.Errorf("preflight: target is required")
	}
	if strings.TrimSpace(c.ChainPath) == "" {
		return Summary{}, fmt.Errorf("preflight: chain path is required")
	}
	if strings.TrimSpace(c.SeedPath) == "" {
		return Summary{}, fmt.Errorf("preflight: seed path is required")
	}
	if c.Timeout <= 0 {
		c.Timeout = defaultTimeout
	}

	chain, err := autotron.LoadChain(c.ChainPath)
	if err != nil {
		return Summary{}, fmt.Errorf("preflight: load chain %s: %w", c.ChainPath, err)
	}

	runner := &autotron.Runner{Logger: c.Logger}
	if c.ScopePath != "" {
		scope, err := pkgscope.Load(c.ScopePath)
		if err != nil {
			return Summary{}, fmt.Errorf("preflight: load scope %s: %w", c.ScopePath, err)
		}
		runner.Scope = scope
	} else {
		runner.Scope = pkgscope.FromTarget(c.Target)
	}
	// Auto-approve every step. The user already approved the
	// engagement at scan-start; surfacing per-step prompts during
	// pre-flight would defeat the point.
	runner.ApprovalFn = autotron.AutoApproveAll()

	if c.AuditDir != "" {
		if al, err := audit.NewLogger(c.AuditDir); err == nil {
			runner.AuditLog = al
			defer al.Close()
		} else {
			c.Logger.Warn("preflight: audit logger unavailable; chain runs without hash-chain", "err", err)
		}
	}

	runCtx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()

	start := time.Now()
	c.Logger.Info("preflight: starting chain",
		"chain", chain.Name, "target", c.Target, "steps", len(chain.Steps))
	result, err := runner.RunSimple(runCtx, chain, c.Target)
	elapsed := time.Since(start)
	if err != nil {
		// Surface as warning, not failure — write whatever partial
		// roster we have. Re-running the chain costs little; aborting
		// preflight would leave the LLM with a cold loot queue.
		c.Logger.Warn("preflight: chain returned error; using partial results",
			"err", err, "elapsed", elapsed)
	}

	subs, urls := extractRoster(result, c.Target)
	records := buildSeed(subs, urls)
	if err := writeSeed(c.SeedPath, records); err != nil {
		return Summary{}, fmt.Errorf("preflight: write seed: %w", err)
	}

	timings := summarizeSteps(result.Steps)
	for _, t := range timings {
		c.Logger.Info("preflight: step timing",
			"step_id", t.StepID,
			"tool", t.Tool,
			"duration_ms", t.Duration.Milliseconds(),
			"bytes_out", t.BytesOut,
			"exit_code", t.ExitCode,
			"skipped", t.Skipped)
	}

	sum := Summary{
		Target:      c.Target,
		Subdomains:  len(subs),
		LiveURLs:    len(urls),
		LootRecords: len(records),
		SeedPath:    c.SeedPath,
		Elapsed:     elapsed,
		ChainName:   chain.Name,
		StepCount:   len(chain.Steps),
		StepTimings: timings,
	}
	c.Logger.Info("preflight: complete",
		"target", sum.Target,
		"subdomains", sum.Subdomains,
		"live_urls", sum.LiveURLs,
		"loot_records", sum.LootRecords,
		"elapsed", sum.Elapsed)
	return sum, nil
}

// ── parsing ─────────────────────────────────────────────────────────────────

// httpxLine is the subset of httpx -json fields we care about. httpx
// emits one of these objects per probed host.
type httpxLine struct {
	URL        string   `json:"url"`
	StatusCode int      `json:"status_code"`
	Title      string   `json:"title"`
	Tech       []string `json:"tech"`
	Host       string   `json:"host"`
}

// extractRoster walks the autotron result, pulling subdomains out of
// the subfinder step and live URLs out of the httpx step. Unknown
// step IDs are ignored so users can extend recon-basic without
// breaking preflight.
func extractRoster(r autotron.Result, target string) (subs []string, urls []httpxLine) {
	seen := map[string]bool{}
	for _, step := range r.Steps {
		switch step.StepID {
		case "subfinder":
			for _, ln := range strings.Split(string(step.Stdout), "\n") {
				h := strings.TrimSpace(ln)
				if h == "" || strings.HasPrefix(h, "#") {
					continue
				}
				if seen[h] {
					continue
				}
				seen[h] = true
				subs = append(subs, h)
			}
		case "httpx":
			for _, ln := range strings.Split(string(step.Stdout), "\n") {
				ln = strings.TrimSpace(ln)
				if ln == "" || !strings.HasPrefix(ln, "{") {
					continue
				}
				var h httpxLine
				if err := json.Unmarshal([]byte(ln), &h); err != nil {
					continue
				}
				if h.URL == "" {
					continue
				}
				urls = append(urls, h)
			}
		}
	}
	// If subfinder ran cold (no API keys, no results), at least seed
	// the apex so the LLM has somewhere to start.
	if len(subs) == 0 && target != "" {
		subs = append(subs, target)
	}
	sort.Strings(subs)
	return subs, urls
}

// ── seed building ───────────────────────────────────────────────────────────

// seedRecord mirrors agentstate.SeedRecord. Kept as a local copy so
// preflight does NOT import fieldkit-mcp.
type seedRecord struct {
	Type     string `json:"type"`
	Value    string `json:"value"`
	Priority string `json:"priority"`
	Source   string `json:"source"`
}

// buildSeed converts the discovered roster into loot rows. Priority
// policy:
//   - subdomain → "medium" (raw lead, needs follow-up probing)
//   - endpoint, 2xx + tech detected → "high"
//   - endpoint, 2xx no tech         → "medium"
//   - endpoint, 3xx/4xx/5xx         → "low"
func buildSeed(subs []string, urls []httpxLine) []seedRecord {
	recs := make([]seedRecord, 0, len(subs)+len(urls))
	for _, s := range subs {
		recs = append(recs, seedRecord{
			Type:     "subdomain",
			Value:    s,
			Priority: "medium",
			Source:   "preflight:subfinder",
		})
	}
	for _, h := range urls {
		priority := classifyEndpoint(h)
		// Compact "URL  [status]  tech1,tech2  title" value so
		// loot_list output stays readable.
		var b strings.Builder
		b.WriteString(h.URL)
		if h.StatusCode > 0 {
			fmt.Fprintf(&b, "  [%d]", h.StatusCode)
		}
		if len(h.Tech) > 0 {
			fmt.Fprintf(&b, "  tech=%s", strings.Join(h.Tech, ","))
		}
		if h.Title != "" {
			fmt.Fprintf(&b, "  title=%q", truncate(h.Title, 80))
		}
		recs = append(recs, seedRecord{
			Type:     "endpoint",
			Value:    b.String(),
			Priority: priority,
			Source:   "preflight:httpx",
		})
	}
	return recs
}

func classifyEndpoint(h httpxLine) string {
	switch {
	case h.StatusCode >= 200 && h.StatusCode < 300 && len(h.Tech) > 0:
		return "high"
	case h.StatusCode >= 200 && h.StatusCode < 300:
		return "medium"
	case h.StatusCode == 0:
		return "medium" // httpx may omit status_code on TLS errors
	default:
		return "low"
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// summarizeSteps lifts per-step timings out of an autotron Result for
// callers that want to surface bottlenecks. Pure function — no side
// effects, ordering preserved, errors stringified for JSON-encode
// friendliness.
func summarizeSteps(steps []autotron.StepResult) []StepTiming {
	if len(steps) == 0 {
		return nil
	}
	out := make([]StepTiming, 0, len(steps))
	for _, s := range steps {
		t := StepTiming{
			StepID:   s.StepID,
			Tool:     s.Tool,
			Duration: s.Duration,
			BytesOut: len(s.Stdout),
			ExitCode: s.ExitCode,
			Skipped:  s.Skipped,
		}
		if s.Err != nil {
			t.Err = s.Err.Error()
		}
		out = append(out, t)
	}
	return out
}

// writeSeed materializes the seed records as JSONL.
func writeSeed(path string, recs []seedRecord) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	fh, err := os.Create(path)
	if err != nil {
		return err
	}
	defer fh.Close()
	enc := json.NewEncoder(fh)
	enc.SetEscapeHTML(false)
	for _, r := range recs {
		if err := enc.Encode(r); err != nil {
			return err
		}
	}
	return nil
}

// hostFromURL extracts the bare host from a URL string, returning
// "" on parse failure. Exposed for the rare case a caller wants to
// post-process URLs against the scope.
func hostFromURL(s string) string {
	u, err := url.Parse(s)
	if err != nil {
		return ""
	}
	return u.Host
}

// Prepare is a convenience wrapper around Run that handles the
// preconditions both CLI (zoidberg solve) and channel runner
// (Discord/Slack) share:
//
//  1. If chainsDir is empty or recon-basic.yaml is missing, skip
//     gracefully and return "" — caller treats empty as "cold start".
//  2. Generate a unique seed-file path under os.TempDir().
//  3. Invoke Run and surface the summary via the caller-supplied
//     onProgress callback (called twice: once before Run starts, once
//     after it returns). Callers use this to emit chat-mode events or
//     CLI progress lines. onProgress may be nil.
//
// Returns the seed path on success, "" on any precondition failure or
// chain error. Errors are logged via the provided logger; never
// returned, because cold-start is always a valid fallback.
//
// This keeps the "should preflight even run?" policy in one place and
// out of the two call sites that drive solver.Config.LootSeedPath.
func Prepare(ctx context.Context, target, scopePath, chainsDir, auditDir string, logger *slog.Logger, onProgress func(stage string, sum *Summary)) string {
	if logger == nil {
		logger = slog.Default()
	}
	if chainsDir == "" {
		logger.Info("preflight: skipped (no chains dir configured)",
			"target", target)
		return ""
	}
	chainPath := filepath.Join(chainsDir, "recon-basic.yaml")
	if _, err := os.Stat(chainPath); err != nil {
		logger.Warn("preflight: chain file unavailable; skipping",
			"chain_path", chainPath, "err", err)
		return ""
	}
	seedPath := filepath.Join(os.TempDir(),
		fmt.Sprintf("zoidberg-loot-seed-%d.jsonl", time.Now().UnixNano()))

	if onProgress != nil {
		onProgress("start", nil)
	}
	sum, err := Run(ctx, Config{
		Target:    target,
		ScopePath: scopePath,
		ChainPath: chainPath,
		SeedPath:  seedPath,
		AuditDir:  auditDir,
		Logger:    logger,
	})
	if err != nil {
		logger.Warn("preflight: failed; starting cold",
			"err", err, "target", target)
		return ""
	}
	logger.Info("preflight: roster seeded",
		"target", sum.Target,
		"subdomains", sum.Subdomains,
		"live_urls", sum.LiveURLs,
		"loot_records", sum.LootRecords,
		"elapsed_ms", sum.Elapsed.Milliseconds(),
		"seed_path", sum.SeedPath)
	if onProgress != nil {
		onProgress("complete", &sum)
	}
	return sum.SeedPath
}
