//go:build integration

package dispatcher

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ResistanceIsUseless/zoidberg/internal/agent"
	"github.com/ResistanceIsUseless/zoidberg/internal/config"
	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

// isCtxErr returns true when err is or wraps a context cancellation /
// deadline-exceeded error. The autotron.Runner wraps ctx errors with
// step ID prefixes (e.g. "step subfinder: context deadline exceeded"),
// so a plain errors.Is(err, context.DeadlineExceeded) misses them.
// We match on both the unwrapped sentinel and the string fallback for
// belt-and-suspenders coverage.
func isCtxErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	s := err.Error()
	return strings.Contains(s, "context canceled") || strings.Contains(s, "context deadline exceeded")
}

// TestRun_RealReconBasicAgainstExampleCom is an integration-level
// smoke test that exercises the full dispatcher → autotron.Runner →
// Neo4j path against a benign live target. Skipped unless:
//
//   - go test is invoked with -tags=integration
//   - NEO4J_URI / NEO4J_USERNAME / NEO4J_PASSWORD env vars are set
//   - The neo4j container at NEO4J_URI is reachable
//
// What it validates (substrate-only):
//   - Chain YAML loads from disk
//   - Neo4j connection establishes
//   - At least one event fires (proves OnEvent callback path)
//   - dispatcher.Run returns (success or context.DeadlineExceeded —
//     subfinder against IANA-reserved example.com legitimately
//     hangs across data sources, so we don't assert success)
//
// What it does NOT validate (deferred):
//   - Full chain completion (subfinder + dnsx + httpx can exceed
//     5min cold-start on slow networks)
//   - Specific finding types / severities
//   - Tier-2 technique / validate chains
//
// To exercise the full pipeline manually, point at a real engagement
// target and run with a longer timeout — the test scaffolding is the
// same; only the target and ctx deadline change.
func TestRun_RealReconBasicAgainstExampleCom(t *testing.T) {
	uri := os.Getenv("NEO4J_URI")
	if uri == "" {
		t.Skip("NEO4J_URI not set; skipping integration test")
	}
	user := os.Getenv("NEO4J_USERNAME")
	if user == "" {
		user = "neo4j"
	}
	pass := os.Getenv("NEO4J_PASSWORD")
	if pass == "" {
		t.Skip("NEO4J_PASSWORD not set; skipping integration test")
	}

	chainsDir := os.Getenv("ZOIDBERG_TEST_CHAINS_DIR")
	if chainsDir == "" {
		// Default to the sibling autotron checkout for local dev.
		chainsDir = "../../../autotron/chains"
	}
	if _, err := os.Stat(chainsDir); err != nil {
		t.Skipf("chains dir %s not found: %v", chainsDir, err)
	}

	sessionID := "test-dispatcher-" + time.Now().Format("20060102150405")

	// 30s is intentionally short — we're validating substrate wiring
	// (load chain, dial neo4j, fire OnEvent), not full chain
	// completion. A cold subfinder run can exceed 2 minutes on slow
	// networks; we accept context.DeadlineExceeded as a non-failure
	// outcome here.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	var eventCount int
	var sawAnalysis bool
	err := Run(ctx, Config{
		Target:    "example.com",
		Mode:      "recon",
		SessionID: sessionID,
		ChainsDir: chainsDir,
		AuditDir:  t.TempDir(),
		Neo4j: config.Neo4jConfig{
			URI:      uri,
			Username: user,
			Password: pass,
		},
		OnEvent: func(ev agent.Event) {
			eventCount++
			t.Logf("event: %s", ev.Type)
			if ev.Type == "analysis" {
				sawAnalysis = true
			}
		},
	})
	// Accept either clean completion or deadline-exceeded; both
	// prove the substrate works. The only real failure is a setup
	// error (missing chain YAML, neo4j auth failure, etc).
	if err != nil && err != context.DeadlineExceeded && !isCtxErr(err) {
		t.Fatalf("dispatcher.Run failed with non-timeout error: %v", err)
	}
	if eventCount == 0 {
		t.Errorf("expected at least one event, got zero")
	}
	if !sawAnalysis {
		t.Errorf("expected analysis event (dispatcher: running chain...), none observed")
	}

	// Verify Neo4j is queryable with the session ID we passed (proves
	// connection + ScanRunID propagation independently of whether the
	// chain steps had time to produce nodes). Use a fresh context —
	// the chain ctx is already expired by deadline when we reach
	// here, which would otherwise turn the verification query into a
	// connection timeout.
	verifyCtx, verifyCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer verifyCancel()
	drv, err := neo4j.NewDriverWithContext(uri, neo4j.BasicAuth(user, pass, ""))
	if err != nil {
		t.Fatalf("neo4j driver: %v", err)
	}
	defer drv.Close(verifyCtx)
	sess := drv.NewSession(verifyCtx, neo4j.SessionConfig{})
	defer sess.Close(verifyCtx)

	rec, err := sess.Run(verifyCtx,
		"MATCH (n) WHERE n.scan_run_id = $sid RETURN count(n) AS c",
		map[string]any{"sid": sessionID})
	if err != nil {
		t.Fatalf("neo4j query: %v", err)
	}
	if rec.Next(verifyCtx) {
		c, _ := rec.Record().Get("c")
		t.Logf("nodes tagged with scan_run_id=%s: %v", sessionID, c)
		// Note: recon-basic against example.com legitimately produces
		// zero subdomains (IANA reserved). We log the count for
		// visibility but don't assert > 0 — that would make the test
		// flaky on networks that block subfinder's data sources.
	}
}
