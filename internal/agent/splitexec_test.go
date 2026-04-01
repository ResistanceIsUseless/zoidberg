package agent

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/ResistanceIsUseless/zoidberg/internal/tools"
)

// ── mergeShardResults tests ────────────────────────────────────────────────

func TestMergeShardResults_AllSuccess(t *testing.T) {
	results := []shardResult{
		{
			shard:   tools.Shard{Target: "10.0.0.1"},
			result:  &tools.RunResult{Tool: "nmap", Stdout: []byte("host1-data"), ExitCode: 0},
			elapsed: 5 * time.Second,
		},
		{
			shard:   tools.Shard{Target: "10.0.0.2"},
			result:  &tools.RunResult{Tool: "nmap", Stdout: []byte("host2-data"), ExitCode: 0},
			elapsed: 3 * time.Second,
		},
	}
	merged := mergeShardResults("nmap", "10.0.0.0/30", results, 120)

	if merged.Error != nil {
		t.Errorf("expected no error, got %v", merged.Error)
	}
	if merged.ExitCode != 0 {
		t.Errorf("expected ExitCode=0, got %d", merged.ExitCode)
	}
	stdout := string(merged.Stdout)
	if !strings.Contains(stdout, "host1-data") || !strings.Contains(stdout, "host2-data") {
		t.Errorf("merged stdout missing shard data: %q", stdout)
	}
}

func TestMergeShardResults_AllFailed(t *testing.T) {
	results := []shardResult{
		{
			shard: tools.Shard{Target: "10.0.0.1"},
			err:   fmt.Errorf("context deadline exceeded"),
		},
		{
			shard: tools.Shard{Target: "10.0.0.2"},
			err:   fmt.Errorf("context deadline exceeded"),
		},
	}
	merged := mergeShardResults("nmap", "10.0.0.0/30", results, 120)

	if merged.Error == nil {
		t.Error("expected error when all shards failed")
	}
	if merged.ExitCode != -1 {
		t.Errorf("expected ExitCode=-1, got %d", merged.ExitCode)
	}
}

func TestMergeShardResults_PartialFailure(t *testing.T) {
	results := []shardResult{
		{
			shard:   tools.Shard{Target: "10.0.0.1"},
			result:  &tools.RunResult{Tool: "nmap", Stdout: []byte("host1-ok"), ExitCode: 0},
			elapsed: 5 * time.Second,
		},
		{
			shard:   tools.Shard{Target: "10.0.0.2"},
			result:  &tools.RunResult{Tool: "nmap", Stdout: []byte("host2-partial"), ExitCode: -1},
			err:     fmt.Errorf("context deadline exceeded"),
			elapsed: 120 * time.Second,
		},
	}
	merged := mergeShardResults("nmap", "10.0.0.0/30", results, 120)

	if merged.Error != nil {
		t.Errorf("expected no error for partial success, got %v", merged.Error)
	}
	stdout := string(merged.Stdout)
	if !strings.Contains(stdout, "host1-ok") {
		t.Error("missing successful shard output")
	}
	if !strings.Contains(stdout, "host2-partial") {
		t.Error("missing failed shard partial output")
	}
}

func TestMergeShardResults_NilResults(t *testing.T) {
	results := []shardResult{
		{
			shard: tools.Shard{Target: "10.0.0.1"},
			// result is nil — shard never got to run (e.g., context cancelled before semaphore)
			err: fmt.Errorf("context cancelled"),
		},
	}
	merged := mergeShardResults("nmap", "10.0.0.0/32", results, 120)

	if merged.Error == nil {
		t.Error("expected error when all shards failed with nil results")
	}
}

func TestCountSuccessful(t *testing.T) {
	results := []shardResult{
		{result: &tools.RunResult{ExitCode: 0}},
		{err: fmt.Errorf("failed")},
		{result: &tools.RunResult{ExitCode: 0}},
		{result: nil, err: fmt.Errorf("never ran")},
	}
	if got := countSuccessful(results); got != 2 {
		t.Errorf("countSuccessful = %d, want 2", got)
	}
}
