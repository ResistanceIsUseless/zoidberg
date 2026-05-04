// Package fleet dispatches tool jobs to local or remote workers based on
// operator-defined routing policy. It is the zoidberg-side complement of
// fieldkit-mcp's worker mode: zoidberg decides where jobs run, fieldkit-mcp
// executes them.
package fleet

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/ResistanceIsUseless/zoidberg/pkg/audit"
	"github.com/ResistanceIsUseless/zoidberg/pkg/proto"
)

// Worker executes jobs and reports health.
type Worker interface {
	Run(ctx context.Context, tool string, args []string, target string) (*proto.Result, error)
	Health(ctx context.Context) error
	Name() string
}

// Fleet routes jobs to workers based on policy, with health-aware fallback.
type Fleet struct {
	policy  *Policy
	workers map[string]Worker // pool name → worker
	local   Worker            // always-available fallback
	health  *HealthChecker
	audit   *audit.Logger
	logger  *slog.Logger

	mu sync.RWMutex
}

func (f *Fleet) log() *slog.Logger {
	if f.logger != nil {
		return f.logger
	}
	return slog.Default()
}

// Config configures a Fleet instance.
type Config struct {
	PolicyPath string // path to fleet.yaml
	AuditLog   *audit.Logger
	Logger     *slog.Logger
}

// New creates a Fleet from a config file. Returns nil if no fleet.yaml exists
// (caller should fall back to local-only execution).
func New(cfg Config) (*Fleet, error) {
	policy, workers, err := LoadConfig(cfg.PolicyPath)
	if err != nil {
		return nil, fmt.Errorf("load fleet config: %w", err)
	}

	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	f := &Fleet{
		policy:  policy,
		workers: workers,
		local:   &LocalWorker{},
		audit:   cfg.AuditLog,
		logger:  logger,
	}

	f.health = NewHealthChecker(f.workers, 30*time.Second, logger)
	return f, nil
}

// Start begins background health checking. Call Stop to clean up.
func (f *Fleet) Start() {
	if f.health != nil {
		f.health.Start()
	}
}

// Stop halts background health checking.
func (f *Fleet) Stop() {
	if f.health != nil {
		f.health.Stop()
	}
}

// Dispatch routes a job to the appropriate worker based on policy.
// On remote failure, falls back to local execution.
func (f *Fleet) Dispatch(ctx context.Context, tool string, args []string, target string) (*proto.Result, error) {
	pool := f.policy.Route(tool)
	fallback := false
	reason := ""

	// Try remote worker if not local.
	if pool != "local" {
		f.mu.RLock()
		w, ok := f.workers[pool]
		f.mu.RUnlock()

		if ok && w != nil {
			// Check health before dispatching.
			if f.health != nil && !f.health.IsHealthy(pool) {
				f.log().Warn("worker unhealthy, falling back to local",
					"pool", pool, "tool", tool)
				fallback = true
				reason = "remote_unhealthy"
			} else {
				result, err := w.Run(ctx, tool, args, target)
				if err == nil {
					f.logDispatch(ctx, tool, target, pool, false, "")
					return result, nil
				}
				f.log().Warn("remote worker failed, falling back to local",
					"pool", pool, "tool", tool, "err", err)
				fallback = true
				reason = fmt.Sprintf("remote_error: %v", err)
			}
		} else {
			fallback = true
			reason = "pool_not_found"
		}
	}

	// Local execution (primary or fallback).
	result, err := f.local.Run(ctx, tool, args, target)
	if err != nil {
		return nil, fmt.Errorf("local execution failed: %w", err)
	}

	workerName := "local"
	if fallback {
		workerName = "local+fallback"
	}
	result.Worker = workerName
	f.logDispatch(ctx, tool, target, workerName, fallback, reason)

	return result, nil
}

// Status returns the health status of all configured workers.
func (f *Fleet) Status() map[string]WorkerStatus {
	if f.health == nil {
		return nil
	}
	return f.health.StatusAll()
}

func (f *Fleet) logDispatch(ctx context.Context, tool, target, worker string, fallback bool, reason string) {
	if f.audit == nil {
		return
	}

	exitCode := 0
	e := audit.Event{
		Timestamp: time.Now().UTC(),
		Actor:     "zoidberg",
		EventType: "job_dispatch",
		Tool:      tool,
		Target:    target,
		Worker:    worker,
		ExitCode:  &exitCode,
	}
	if reason != "" {
		e.Err = reason
	}

	if err := f.audit.Append(ctx, e); err != nil {
		f.log().Error("failed to log dispatch", "err", err)
	}
}
