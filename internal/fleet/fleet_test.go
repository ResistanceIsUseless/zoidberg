package fleet

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ResistanceIsUseless/zoidberg/pkg/proto"
)

// mockWorker implements Worker for testing.
type mockWorker struct {
	name      string
	result    *proto.Result
	err       error
	healthy   bool
	callCount int
}

func (m *mockWorker) Name() string { return m.name }
func (m *mockWorker) Run(_ context.Context, tool string, args []string, target string) (*proto.Result, error) {
	m.callCount++
	if m.err != nil {
		return nil, m.err
	}
	return m.result, nil
}
func (m *mockWorker) Health(_ context.Context) error {
	if !m.healthy {
		return fmt.Errorf("unhealthy")
	}
	return nil
}

func TestPolicyRouteToolOverride(t *testing.T) {
	p := &Policy{
		ToolOverrides:  map[string]string{"nuclei": "azure-east"},
		CategoryRoutes: map[string]string{CategoryActive: "cf"},
		Default:        "local",
	}

	if got := p.Route("nuclei"); got != "azure-east" {
		t.Errorf("expected azure-east, got %s", got)
	}
}

func TestPolicyRouteCategoryFallback(t *testing.T) {
	p := &Policy{
		CategoryRoutes: map[string]string{CategoryActive: "azure"},
		Default:        "local",
	}

	// httpx is in CategoryActive
	if got := p.Route("httpx"); got != "azure" {
		t.Errorf("expected azure, got %s", got)
	}
}

func TestPolicyRouteDefault(t *testing.T) {
	p := &Policy{Default: "cf"}

	// Unknown tool falls to default.
	if got := p.Route("custom-tool"); got != "cf" {
		t.Errorf("expected cf, got %s", got)
	}
}

func TestPolicyRouteNilPolicy(t *testing.T) {
	var p *Policy
	if got := p.Route("anything"); got != "local" {
		t.Errorf("expected local for nil policy, got %s", got)
	}
}

func TestFleetDispatchRemote(t *testing.T) {
	remote := &mockWorker{
		name:    "azure-east",
		result:  &proto.Result{JobID: "test-1", ExitCode: 0, Worker: "azure-east"},
		healthy: true,
	}

	f := &Fleet{
		policy: &Policy{
			ToolOverrides: map[string]string{"nuclei": "azure-east"},
		},
		workers: map[string]Worker{"azure-east": remote},
		local:   &mockWorker{name: "local", result: &proto.Result{Worker: "local"}, healthy: true},
		health:  NewHealthChecker(map[string]Worker{"azure-east": remote}, time.Hour, nil),
	}
	// Mark healthy manually.
	f.health.status["azure-east"].Healthy = true

	result, err := f.Dispatch(context.Background(), "nuclei", []string{"-t", "cves/"}, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if result.Worker != "azure-east" {
		t.Errorf("expected azure-east worker, got %s", result.Worker)
	}
	if remote.callCount != 1 {
		t.Errorf("expected 1 remote call, got %d", remote.callCount)
	}
}

func TestFleetDispatchFallbackOnError(t *testing.T) {
	remote := &mockWorker{
		name:    "azure-east",
		err:     fmt.Errorf("connection refused"),
		healthy: true,
	}
	local := &mockWorker{
		name:    "local",
		result:  &proto.Result{JobID: "local-1", ExitCode: 0, Worker: "local"},
		healthy: true,
	}

	f := &Fleet{
		policy: &Policy{
			ToolOverrides: map[string]string{"nuclei": "azure-east"},
		},
		workers: map[string]Worker{"azure-east": remote},
		local:   local,
		health:  NewHealthChecker(map[string]Worker{"azure-east": remote}, time.Hour, nil),
	}
	f.health.status["azure-east"].Healthy = true

	result, err := f.Dispatch(context.Background(), "nuclei", nil, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if result.Worker != "local+fallback" {
		t.Errorf("expected local+fallback, got %s", result.Worker)
	}
}

func TestFleetDispatchFallbackOnUnhealthy(t *testing.T) {
	remote := &mockWorker{name: "azure-east", healthy: false}
	local := &mockWorker{
		name:    "local",
		result:  &proto.Result{JobID: "local-1", ExitCode: 0, Worker: "local"},
		healthy: true,
	}

	f := &Fleet{
		policy: &Policy{
			ToolOverrides: map[string]string{"nuclei": "azure-east"},
		},
		workers: map[string]Worker{"azure-east": remote},
		local:   local,
		health:  NewHealthChecker(map[string]Worker{"azure-east": remote}, time.Hour, nil),
	}
	f.health.status["azure-east"].Healthy = false

	result, err := f.Dispatch(context.Background(), "nuclei", nil, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if result.Worker != "local+fallback" {
		t.Errorf("expected local+fallback, got %s", result.Worker)
	}
	// Remote should NOT have been called.
	if remote.callCount != 0 {
		t.Errorf("expected 0 remote calls, got %d", remote.callCount)
	}
}

func TestFleetDispatchLocal(t *testing.T) {
	local := &mockWorker{
		name:    "local",
		result:  &proto.Result{JobID: "local-1", ExitCode: 0, Worker: "local"},
		healthy: true,
	}

	f := &Fleet{
		policy:  &Policy{Default: "local"},
		workers: map[string]Worker{},
		local:   local,
	}

	result, err := f.Dispatch(context.Background(), "subfinder", nil, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if result.Worker != "local" {
		t.Errorf("expected local, got %s", result.Worker)
	}
}

func TestHTTPWorkerRoundTrip(t *testing.T) {
	// Simulate a fieldkit-mcp worker.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			w.WriteHeader(http.StatusOK)
			return
		}
		if r.URL.Path != "/job" || r.Method != http.MethodPost {
			w.WriteHeader(http.StatusNotFound)
			return
		}

		var job wireJob
		if err := json.NewDecoder(r.Body).Decode(&job); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}

		result := wireResult{
			JobID:      job.ID,
			Stdout:     []byte("test output"),
			ExitCode:   0,
			DurationMS: 150,
			Worker:     "test-worker",
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(result)
	}))
	defer srv.Close()

	worker := &HTTPWorker{
		URL:    srv.URL,
		Secret: []byte("test-secret"),
	}

	// Test Run.
	result, err := worker.Run(context.Background(), "nuclei", []string{"-t", "cves/"}, "example.com")
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if result.ExitCode != 0 {
		t.Errorf("expected exit code 0, got %d", result.ExitCode)
	}
	if result.Worker != "test-worker" {
		t.Errorf("expected test-worker, got %s", result.Worker)
	}

	// Test Health.
	if err := worker.Health(context.Background()); err != nil {
		t.Errorf("Health check failed: %v", err)
	}
}

func TestHealthChecker(t *testing.T) {
	healthy := &mockWorker{name: "good", healthy: true}
	unhealthy := &mockWorker{name: "bad", healthy: false}

	workers := map[string]Worker{
		"good": healthy,
		"bad":  unhealthy,
	}

	hc := NewHealthChecker(workers, 100*time.Millisecond, nil)
	hc.Start()
	defer hc.Stop()

	// Wait for first check.
	time.Sleep(200 * time.Millisecond)

	if !hc.IsHealthy("good") {
		t.Error("expected 'good' to be healthy")
	}
	if hc.IsHealthy("bad") {
		t.Error("expected 'bad' to be unhealthy")
	}

	// Fix the unhealthy worker and wait for recovery.
	unhealthy.healthy = true
	time.Sleep(200 * time.Millisecond)

	if !hc.IsHealthy("bad") {
		t.Error("expected 'bad' to recover")
	}
}
