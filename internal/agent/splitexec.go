package agent

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ResistanceIsUseless/zoidberg/internal/tools"
)

// shardResult captures the outcome of one shard execution.
type shardResult struct {
	shard   tools.Shard
	result  *tools.RunResult
	err     error
	elapsed time.Duration
}

// splitAndExecute checks if a tool's target should be split into parallel
// shards. If so, it fans out execution across shards, merges results, and
// returns a combined RunResult that looks like a single execution to the
// caller. If splitting doesn't apply, returns nil and the caller falls
// through to normal executeToolWithRetry.
//
// The split is transparent to the rest of the pipeline — parsing, signal
// analysis, yield tracking, etc. all see a single merged RunResult.
func (a *Agent) splitAndExecute(
	ctx context.Context,
	sessionID string,
	manifest *tools.ToolManifest,
	decision *ToolDecision,
) *tools.RunResult {
	target := decision.Args["target"]
	shards := tools.SplitTarget(manifest, target)
	if shards == nil {
		return nil // no split — caller should use normal execution
	}

	maxParallel := tools.ShardMaxParallel(manifest)
	shardTimeout := tools.ShardTimeout(manifest)

	log.Printf("[split] Splitting %s target %q into %d shards (%d parallel, %ds per shard)",
		decision.Tool, target, len(shards), maxParallel, shardTimeout)

	a.emit("tool_split", EventToolSplit{
		Tool:        decision.Tool,
		Target:      target,
		ShardCount:  len(shards),
		MaxParallel: maxParallel,
		Strategy:    manifest.Splitting.Strategy,
	})

	// Fan out: run shards with bounded parallelism.
	results := a.executeShards(ctx, sessionID, manifest, decision, shards, maxParallel, shardTimeout)

	// Fan in: merge all shard results into one RunResult.
	merged := mergeShardResults(decision.Tool, target, results, shardTimeout)

	log.Printf("[split] %s: %d/%d shards succeeded, merged %d bytes stdout",
		decision.Tool, countSuccessful(results), len(shards), len(merged.Stdout))

	return merged
}

// executeShards runs all shards with bounded parallelism using a semaphore.
// Each shard gets its own args copy with the target replaced and its own
// timeout context. The parent tool's rate limit slot is already held by
// the caller — shards share it via a local semaphore only.
func (a *Agent) executeShards(
	ctx context.Context,
	sessionID string,
	manifest *tools.ToolManifest,
	decision *ToolDecision,
	shards []tools.Shard,
	maxParallel int,
	shardTimeoutSec int,
) []shardResult {
	var (
		mu      sync.Mutex
		results = make([]shardResult, len(shards))
		wg      sync.WaitGroup
	)

	// Semaphore for bounding shard parallelism.
	sem := make(chan struct{}, maxParallel)

	// Create a per-shard manifest with reduced timeout.
	shardManifest := *manifest
	shardManifest.Timeout = shardTimeoutSec

	// Progress counters for periodic summary logging.
	var completed atomic.Int64
	var withOutput atomic.Int64
	var withErrors atomic.Int64
	total := int64(len(shards))

	// Log progress every N completions instead of per-shard.
	// For small splits (<20), log every 5; otherwise every 10% (min 10).
	progressInterval := int64(len(shards) / 10)
	if progressInterval < 5 {
		progressInterval = 5
	}
	if progressInterval > 50 {
		progressInterval = 50
	}

	for i, shard := range shards {
		wg.Add(1)
		go func(idx int, s tools.Shard) {
			defer wg.Done()

			// Panic recovery — one shard must not crash the process.
			defer func() {
				if r := recover(); r != nil {
					log.Printf("[split] PANIC in shard %d/%d of %s (target %s): %v",
						idx+1, len(shards), decision.Tool, s.Target, r)
					mu.Lock()
					results[idx] = shardResult{
						shard: s,
						err:   fmt.Errorf("panic: %v", r),
					}
					mu.Unlock()
				}
			}()

			// Acquire semaphore slot.
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				mu.Lock()
				results[idx] = shardResult{
					shard: s,
					err:   ctx.Err(),
				}
				mu.Unlock()
				return
			}

			// Build per-shard args: copy parent args, override target.
			shardArgs := make(map[string]string, len(decision.Args))
			for k, v := range decision.Args {
				shardArgs[k] = v
			}
			shardArgs["target"] = s.Target

			// Create per-shard timeout context.
			shardCtx, cancel := context.WithTimeout(ctx, time.Duration(shardTimeoutSec)*time.Second)
			defer cancel()

			start := time.Now()
			var runResult *tools.RunResult

			// Use runner directly — shards bypass the agent's rate limiter
			// because the parent tool already acquired its slot. We set the
			// shard manifest timeout so context.WithTimeout in runner is
			// bounded to the shard's own limit.
			stdin := a.buildStdinFromFindings(sessionID, &shardManifest)
			if stdin != nil {
				runResult = a.runner.RunWithStdinDirect(shardCtx, &shardManifest, shardArgs, stdin)
			} else {
				runResult = a.runner.RunDirect(shardCtx, &shardManifest, shardArgs)
			}

			elapsed := time.Since(start)

			mu.Lock()
			results[idx] = shardResult{
				shard:   s,
				result:  runResult,
				elapsed: elapsed,
			}
			if runResult.Error != nil {
				results[idx].err = runResult.Error
			}
			mu.Unlock()

			// Update progress counters.
			done := completed.Add(1)
			hasOutput := runResult.Error == nil && len(runResult.Stdout) > 0
			if hasOutput {
				withOutput.Add(1)
			}

			failed := withErrors.Load()
			if runResult.Error != nil {
				failed = withErrors.Add(1)
				// Always log failures — they're actionable.
				log.Printf("[split] Shard %d/%d %s target=%s failed in %dms: %v",
					idx+1, len(shards), decision.Tool, s.Target,
					elapsed.Milliseconds(), runResult.Error)
			} else if hasOutput {
				// Log shards that produced output — they found something.
				log.Printf("[split] Shard %d/%d %s target=%s completed in %dms (%d bytes)",
					idx+1, len(shards), decision.Tool, s.Target,
					elapsed.Milliseconds(), len(runResult.Stdout))
			}
			// Silent shards (0 bytes, no error) are NOT logged individually.

			// Emit shard progress event for status bar.
			a.emit("shard_progress", EventShardProgress{
				Tool:     decision.Tool,
				Complete: int(done),
				Total:    int(total),
				Failed:   int(failed),
			})

			// Periodic progress summary (not on last shard — final summary comes from mergeShardResults).
			if done < total && done%progressInterval == 0 {
				log.Printf("[split] Progress: %d/%d shards complete (%d with output, %d failed)",
					done, total, withOutput.Load(), withErrors.Load())
			}
		}(i, shard)
	}

	wg.Wait()
	return results
}

// mergeShardResults combines outputs from all shards into a single RunResult.
// Successful shard outputs are concatenated. Failed shards are logged but
// don't prevent successful ones from being processed.
func mergeShardResults(tool, originalTarget string, results []shardResult, shardTimeoutSec int) *tools.RunResult {
	var (
		stdoutBuf    bytes.Buffer
		stderrBuf    bytes.Buffer
		succeeded    int
		failed       int
		timedOut     int
		totalElapsed time.Duration
		lastErr      error
	)

	for _, r := range results {
		if r.result == nil {
			failed++
			if r.err != nil {
				lastErr = r.err
			}
			continue
		}

		totalElapsed += r.elapsed

		if r.err != nil {
			failed++
			lastErr = r.err

			// Check if this was a timeout.
			if r.result.ExitCode == -1 || strings.Contains(r.err.Error(), "deadline exceeded") {
				timedOut++
			}

			// Still include partial output from failed shards — it may contain
			// useful data (e.g., nmap partial results before timeout).
			if len(r.result.Stdout) > 0 {
				stdoutBuf.Write(r.result.Stdout)
				stdoutBuf.WriteByte('\n')
			}
			if len(r.result.Stderr) > 0 {
				stderrBuf.Write(r.result.Stderr)
				stderrBuf.WriteByte('\n')
			}
			continue
		}

		succeeded++
		if len(r.result.Stdout) > 0 {
			stdoutBuf.Write(r.result.Stdout)
			stdoutBuf.WriteByte('\n')
		}
		if len(r.result.Stderr) > 0 {
			stderrBuf.Write(r.result.Stderr)
			stderrBuf.WriteByte('\n')
		}
	}

	// Compute average elapsed per shard.
	avgElapsed := time.Duration(0)
	if total := succeeded + failed; total > 0 {
		avgElapsed = totalElapsed / time.Duration(total)
	}

	merged := &tools.RunResult{
		Tool:     tool,
		Stdout:   stdoutBuf.Bytes(),
		Stderr:   stderrBuf.Bytes(),
		ExitCode: 0,
		Duration: totalElapsed, // wall-clock is actually less due to parallelism, but total CPU is this
	}

	// Add a summary header to stderr for observability.
	summary := fmt.Sprintf("[split] %s: %d/%d shards succeeded, %d failed, %d timed out (avg %dms/shard)\n",
		tool, succeeded, len(results), failed, timedOut, avgElapsed.Milliseconds())
	merged.Stderr = append([]byte(summary), merged.Stderr...)

	// If ALL shards failed, propagate error.
	if succeeded == 0 && lastErr != nil {
		merged.Error = fmt.Errorf("all %d shards failed: %w", len(results), lastErr)
		merged.ExitCode = -1
	}

	// If some shards timed out but others succeeded, set command to reflect split.
	merged.Command = fmt.Sprintf("%s [split: %d shards from %s]", tool, len(results), originalTarget)

	return merged
}

// countSuccessful returns the count of shards that completed without error.
func countSuccessful(results []shardResult) int {
	n := 0
	for _, r := range results {
		if r.err == nil && r.result != nil {
			n++
		}
	}
	return n
}
