package fleet

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

// WorkerStatus represents the health state of a worker.
type WorkerStatus struct {
	Healthy   bool
	LastCheck time.Time
	LastErr   error
}

// HealthChecker periodically pings workers and tracks their status.
type HealthChecker struct {
	workers  map[string]Worker
	interval time.Duration
	logger   *slog.Logger

	mu     sync.RWMutex
	status map[string]*WorkerStatus
	cancel context.CancelFunc
	done   chan struct{}
}

// NewHealthChecker creates a health checker for the given workers.
func NewHealthChecker(workers map[string]Worker, interval time.Duration, logger *slog.Logger) *HealthChecker {
	status := make(map[string]*WorkerStatus, len(workers))
	for name := range workers {
		status[name] = &WorkerStatus{Healthy: true} // optimistic start
	}

	return &HealthChecker{
		workers:  workers,
		interval: interval,
		logger:   logger,
		status:   status,
		done:     make(chan struct{}),
	}
}

// Start begins periodic health checking in a background goroutine.
func (h *HealthChecker) Start() {
	ctx, cancel := context.WithCancel(context.Background())
	h.cancel = cancel

	go func() {
		defer close(h.done)

		// Initial check.
		h.checkAll(ctx)

		ticker := time.NewTicker(h.interval)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				h.checkAll(ctx)
			}
		}
	}()
}

// Stop halts the background health checker.
func (h *HealthChecker) Stop() {
	if h.cancel != nil {
		h.cancel()
		<-h.done
	}
}

// IsHealthy returns whether a worker pool is considered healthy.
func (h *HealthChecker) IsHealthy(pool string) bool {
	h.mu.RLock()
	defer h.mu.RUnlock()

	s, ok := h.status[pool]
	if !ok {
		return false
	}
	return s.Healthy
}

// StatusAll returns a snapshot of all worker statuses.
func (h *HealthChecker) StatusAll() map[string]WorkerStatus {
	h.mu.RLock()
	defer h.mu.RUnlock()

	result := make(map[string]WorkerStatus, len(h.status))
	for name, s := range h.status {
		result[name] = *s
	}
	return result
}

func (h *HealthChecker) checkAll(ctx context.Context) {
	var wg sync.WaitGroup
	for name, w := range h.workers {
		name, w := name, w
		wg.Add(1)
		go func() {
			defer wg.Done()
			h.checkOne(ctx, name, w)
		}()
	}
	wg.Wait()
}

func (h *HealthChecker) checkOne(ctx context.Context, name string, w Worker) {
	checkCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	err := w.Health(checkCtx)

	h.mu.Lock()
	defer h.mu.Unlock()

	s := h.status[name]
	wasHealthy := s.Healthy
	s.LastCheck = time.Now()
	s.LastErr = err
	s.Healthy = err == nil

	log := h.logger
	if log == nil {
		log = slog.Default()
	}
	if wasHealthy && !s.Healthy {
		log.Warn("worker became unhealthy", "pool", name, "err", err)
	} else if !wasHealthy && s.Healthy {
		log.Info("worker recovered", "pool", name)
	}
}
