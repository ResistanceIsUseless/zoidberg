package webui

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"sync"
	"time"
)

// ServiceStatus represents the health state of an upstream service.
type ServiceStatus struct {
	Name    string        `json:"name"`
	Healthy bool          `json:"healthy"`
	LastOK  time.Time     `json:"last_ok,omitempty"`
	Latency time.Duration `json:"latency_ms"`
	Error   string        `json:"error,omitempty"`
}

// UpstreamHealth periodically pings upstream services and tracks their status.
type UpstreamHealth struct {
	autotronURL string
	interval    time.Duration
	client      *http.Client

	mu       sync.RWMutex
	services map[string]*ServiceStatus

	cancel context.CancelFunc
	done   chan struct{}
}

// NewUpstreamHealth creates a health checker for upstream services.
// If autotronURL is empty, the checker is a no-op.
func NewUpstreamHealth(autotronURL string) *UpstreamHealth {
	services := make(map[string]*ServiceStatus)
	if autotronURL != "" {
		services["autotron"] = &ServiceStatus{Name: "autotron"}
		services["jsrecon"] = &ServiceStatus{Name: "jsrecon"}
	}

	return &UpstreamHealth{
		autotronURL: autotronURL,
		interval:    15 * time.Second,
		client:      &http.Client{Timeout: 5 * time.Second},
		services:    services,
		done:        make(chan struct{}),
	}
}

// Start begins periodic health checking in a background goroutine.
func (u *UpstreamHealth) Start() {
	if u.autotronURL == "" {
		return
	}

	ctx, cancel := context.WithCancel(context.Background())
	u.cancel = cancel

	go func() {
		defer close(u.done)

		u.checkAll(ctx)

		ticker := time.NewTicker(u.interval)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				u.checkAll(ctx)
			}
		}
	}()
}

// Stop halts the background health checker.
func (u *UpstreamHealth) Stop() {
	if u.cancel != nil {
		u.cancel()
		<-u.done
	}
}

// StatusAll returns a snapshot of all upstream service statuses.
func (u *UpstreamHealth) StatusAll() map[string]ServiceStatus {
	u.mu.RLock()
	defer u.mu.RUnlock()

	result := make(map[string]ServiceStatus, len(u.services))
	for name, s := range u.services {
		result[name] = *s
	}
	return result
}

// IsHealthy returns whether a named upstream service is healthy.
func (u *UpstreamHealth) IsHealthy(name string) bool {
	u.mu.RLock()
	defer u.mu.RUnlock()
	s, ok := u.services[name]
	return ok && s.Healthy
}

func (u *UpstreamHealth) checkAll(ctx context.Context) {
	var wg sync.WaitGroup

	if u.autotronURL != "" {
		wg.Add(2)
		go func() {
			defer wg.Done()
			u.checkOne(ctx, "autotron", u.autotronURL+"/api/summary")
		}()
		go func() {
			defer wg.Done()
			u.checkOne(ctx, "jsrecon", u.autotronURL+"/api/jsrecon/stats")
		}()
	}

	wg.Wait()
}

func (u *UpstreamHealth) checkOne(ctx context.Context, name, url string) {
	start := time.Now()

	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		u.setStatus(name, false, time.Since(start), fmt.Sprintf("request error: %v", err))
		return
	}

	resp, err := u.client.Do(req)
	latency := time.Since(start)
	if err != nil {
		u.setStatus(name, false, latency, fmt.Sprintf("unreachable: %v", err))
		return
	}
	resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		u.setStatus(name, false, latency, fmt.Sprintf("HTTP %d", resp.StatusCode))
		return
	}

	u.setStatus(name, true, latency, "")
}

func (u *UpstreamHealth) setStatus(name string, healthy bool, latency time.Duration, errMsg string) {
	u.mu.Lock()
	defer u.mu.Unlock()

	s, ok := u.services[name]
	if !ok {
		return
	}

	wasHealthy := s.Healthy
	s.Healthy = healthy
	s.Latency = latency
	s.Error = errMsg
	if healthy {
		s.LastOK = time.Now()
	}

	if wasHealthy && !healthy {
		log.Printf("[webui] upstream %s became unhealthy: %s", name, errMsg)
	} else if !wasHealthy && healthy {
		log.Printf("[webui] upstream %s recovered", name)
	}
}

// handleUpstreamHealth handles GET /api/upstream/health.
func (s *Server) handleUpstreamHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "use GET")
		return
	}

	if s.upstream == nil {
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"services": map[string]interface{}{},
		})
		return
	}

	statuses := s.upstream.StatusAll()

	// Convert latency to ms for JSON.
	type statusJSON struct {
		Name      string `json:"name"`
		Healthy   bool   `json:"healthy"`
		LastOK    string `json:"last_ok,omitempty"`
		LatencyMs int64  `json:"latency_ms"`
		Error     string `json:"error,omitempty"`
	}

	result := make(map[string]statusJSON, len(statuses))
	for name, st := range statuses {
		sj := statusJSON{
			Name:      st.Name,
			Healthy:   st.Healthy,
			LatencyMs: st.Latency.Milliseconds(),
			Error:     st.Error,
		}
		if !st.LastOK.IsZero() {
			sj.LastOK = st.LastOK.Format(time.RFC3339)
		}
		result[name] = sj
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"services": result,
	})
}
