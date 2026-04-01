// Package ratelimit provides configurable tool execution throttling for
// the Zoidberg agent. It enforces concurrency limits, per-tool cooldowns,
// and global bandwidth caps to prevent parallel tool runs from saturating
// the network or triggering target-side IDS.
package ratelimit

import (
	"context"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"
)

// ── Configuration ──────────────────────────────────────────────────────────

// ToolRateLimitConfig holds all rate limiting settings for tool execution.
// Loaded from the `rate_limits.tools` section of config.yaml.
type ToolRateLimitConfig struct {
	// MaxConcurrentTools caps how many tools can execute simultaneously.
	// 0 means unlimited (not recommended for network-heavy scans).
	MaxConcurrentTools int `yaml:"max_concurrent_tools"`

	// GlobalCooldownMs is the minimum milliseconds between any two tool
	// launches. Prevents burst-firing tools that all hit the same target.
	GlobalCooldownMs int `yaml:"global_cooldown_ms"`

	// PerToolCooldownMs maps tool names to minimum milliseconds between
	// consecutive runs of that specific tool. Heavy tools like nmap or
	// ffuf should have higher cooldowns than lightweight ones like dnsx.
	PerToolCooldownMs map[string]int `yaml:"per_tool_cooldown_ms"`

	// HeavyToolLimit caps how many "heavy" tools (nmap, masscan, ffuf,
	// nikto, sqlmap, hydra, nuclei) can run at the same time. These are
	// the bandwidth-intensive tools that generate significant traffic.
	HeavyToolLimit int `yaml:"heavy_tool_limit"`
}

// DefaultToolRateLimitConfig returns sensible defaults that prevent
// network saturation without overly throttling lightweight tools.
func DefaultToolRateLimitConfig() ToolRateLimitConfig {
	return ToolRateLimitConfig{
		MaxConcurrentTools: 3,
		GlobalCooldownMs:   500,
		PerToolCooldownMs: map[string]int{
			"nmap":     5000,  // 5s between nmap runs
			"masscan":  10000, // 10s between masscan runs
			"ffuf":     3000,  // 3s between ffuf runs
			"nuclei":   5000,  // 5s between nuclei runs
			"nikto":    5000,
			"sqlmap":   5000,
			"hydra":    10000,
			"gobuster": 3000,
		},
		HeavyToolLimit: 1,
	}
}

// ── Heavy tool classification ──────────────────────────────────────────────

// heavyTools are tools that generate significant network traffic.
// Only HeavyToolLimit of these can run concurrently.
var heavyTools = map[string]bool{
	"nmap":        true,
	"naabu":       true,
	"masscan":     true,
	"ffuf":        true,
	"nuclei":      true,
	"nikto":       true,
	"sqlmap":      true,
	"hydra":       true,
	"gobuster":    true,
	"feroxbuster": true,
	"wfuzz":       true,
	"dirb":        true,
	"zmap":        true,
}

// IsHeavyTool returns true if the named tool is classified as
// bandwidth-intensive and subject to the heavy tool concurrency limit.
func IsHeavyTool(name string) bool {
	return heavyTools[strings.ToLower(name)]
}

// ── ToolLimiter ────────────────────────────────────────────────────────────

// ToolLimiter enforces rate limits on tool execution. It is safe for
// concurrent use and should be shared across all goroutines in a session.
type ToolLimiter struct {
	cfg ToolRateLimitConfig

	// concSem is a counting semaphore for total concurrent tools.
	// Acquire before running, release when done.
	concSem chan struct{}

	// heavySem is a counting semaphore for heavy tools only.
	heavySem chan struct{}

	// mu protects cooldown tracking state.
	mu            sync.Mutex
	lastGlobalRun time.Time            // timestamp of the last tool launch
	lastToolRun   map[string]time.Time // per-tool last-launch timestamps
}

// NewToolLimiter creates a limiter from the provided config. If cfg is
// nil or has zero values, sensible defaults are applied.
func NewToolLimiter(cfg *ToolRateLimitConfig) *ToolLimiter {
	if cfg == nil {
		defaults := DefaultToolRateLimitConfig()
		cfg = &defaults
	}

	// Apply defaults for any zero values.
	if cfg.MaxConcurrentTools <= 0 {
		cfg.MaxConcurrentTools = DefaultToolRateLimitConfig().MaxConcurrentTools
	}
	if cfg.HeavyToolLimit <= 0 {
		cfg.HeavyToolLimit = DefaultToolRateLimitConfig().HeavyToolLimit
	}
	if cfg.GlobalCooldownMs <= 0 {
		cfg.GlobalCooldownMs = DefaultToolRateLimitConfig().GlobalCooldownMs
	}
	if cfg.PerToolCooldownMs == nil {
		cfg.PerToolCooldownMs = DefaultToolRateLimitConfig().PerToolCooldownMs
	}

	return &ToolLimiter{
		cfg:         *cfg,
		concSem:     make(chan struct{}, cfg.MaxConcurrentTools),
		heavySem:    make(chan struct{}, cfg.HeavyToolLimit),
		lastToolRun: make(map[string]time.Time),
	}
}

// Acquire blocks until the tool is allowed to run. It enforces:
//  1. Global concurrency limit (MaxConcurrentTools)
//  2. Heavy tool concurrency limit (HeavyToolLimit)
//  3. Global cooldown between any two tool launches
//  4. Per-tool cooldown between consecutive runs of the same tool
//
// Returns a release function that MUST be called when the tool finishes
// (typically via defer). Returns an error only if ctx is cancelled while
// waiting.
func (tl *ToolLimiter) Acquire(ctx context.Context, toolName string) (release func(), err error) {
	toolLower := strings.ToLower(toolName)
	isHeavy := IsHeavyTool(toolLower)

	// ── Step 1: Acquire global concurrency slot ───────────────────────
	select {
	case tl.concSem <- struct{}{}:
		// Acquired global slot.
	case <-ctx.Done():
		return nil, fmt.Errorf("cancelled waiting for concurrency slot: %w", ctx.Err())
	}

	// ── Step 2: Acquire heavy tool slot if applicable ─────────────────
	if isHeavy {
		select {
		case tl.heavySem <- struct{}{}:
			// Acquired heavy slot.
		case <-ctx.Done():
			// Release the global slot we already acquired.
			<-tl.concSem
			return nil, fmt.Errorf("cancelled waiting for heavy tool slot: %w", ctx.Err())
		}
	}

	// ── Step 3: Enforce cooldowns (hold briefly, don't block semaphore) ──
	tl.mu.Lock()
	now := time.Now()

	// Global cooldown: wait if we launched something too recently.
	globalCD := time.Duration(tl.cfg.GlobalCooldownMs) * time.Millisecond
	if elapsed := now.Sub(tl.lastGlobalRun); elapsed < globalCD {
		wait := globalCD - elapsed
		tl.mu.Unlock()

		log.Printf("[ratelimit] Global cooldown: waiting %s before launching %s", wait.Round(time.Millisecond), toolName)
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			<-tl.concSem
			if isHeavy {
				<-tl.heavySem
			}
			return nil, fmt.Errorf("cancelled during global cooldown: %w", ctx.Err())
		}
		tl.mu.Lock()
		now = time.Now()
	}

	// Per-tool cooldown: wait if this specific tool ran too recently.
	if toolCD, ok := tl.cfg.PerToolCooldownMs[toolLower]; ok && toolCD > 0 {
		cooldown := time.Duration(toolCD) * time.Millisecond
		if lastRun, ran := tl.lastToolRun[toolLower]; ran {
			if elapsed := now.Sub(lastRun); elapsed < cooldown {
				wait := cooldown - elapsed
				tl.mu.Unlock()

				log.Printf("[ratelimit] Per-tool cooldown: waiting %s before re-launching %s", wait.Round(time.Millisecond), toolName)
				select {
				case <-time.After(wait):
				case <-ctx.Done():
					<-tl.concSem
					if isHeavy {
						<-tl.heavySem
					}
					return nil, fmt.Errorf("cancelled during per-tool cooldown: %w", ctx.Err())
				}
				tl.mu.Lock()
				now = time.Now()
			}
		}
	}

	// Record launch timestamps.
	tl.lastGlobalRun = now
	tl.lastToolRun[toolLower] = now
	tl.mu.Unlock()

	// ── Build release function ────────────────────────────────────────
	release = func() {
		<-tl.concSem
		if isHeavy {
			<-tl.heavySem
		}
	}

	return release, nil
}

// Stats returns a snapshot of the limiter's current state for diagnostics.
type LimiterStats struct {
	ActiveTools   int               `json:"active_tools"`
	MaxConcurrent int               `json:"max_concurrent"`
	ActiveHeavy   int               `json:"active_heavy"`
	MaxHeavy      int               `json:"max_heavy"`
	LastToolRuns  map[string]string `json:"last_tool_runs"` // tool → time since last run
}

// Stats returns current limiter statistics for the web UI or logging.
func (tl *ToolLimiter) Stats() LimiterStats {
	tl.mu.Lock()
	defer tl.mu.Unlock()

	now := time.Now()
	lastRuns := make(map[string]string, len(tl.lastToolRun))
	for tool, t := range tl.lastToolRun {
		lastRuns[tool] = now.Sub(t).Round(time.Millisecond).String()
	}

	return LimiterStats{
		ActiveTools:   len(tl.concSem),
		MaxConcurrent: cap(tl.concSem),
		ActiveHeavy:   len(tl.heavySem),
		MaxHeavy:      cap(tl.heavySem),
		LastToolRuns:  lastRuns,
	}
}
