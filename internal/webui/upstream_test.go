package webui

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestUpstreamHealth_NoURL(t *testing.T) {
	u := NewUpstreamHealth("")
	u.Start()
	defer u.Stop()

	statuses := u.StatusAll()
	if len(statuses) != 0 {
		t.Errorf("expected 0 services, got %d", len(statuses))
	}
}

func TestUpstreamHealth_HealthyUpstream(t *testing.T) {
	// Mock autotron server.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/summary":
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(`{"domains":5}`))
		case "/api/jsrecon/stats":
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(`{"sources":10}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	u := NewUpstreamHealth(server.URL)
	u.interval = 100 * time.Millisecond
	u.Start()
	defer u.Stop()

	// Wait for initial check.
	time.Sleep(200 * time.Millisecond)

	statuses := u.StatusAll()
	if len(statuses) != 2 {
		t.Fatalf("expected 2 services, got %d", len(statuses))
	}

	if !statuses["autotron"].Healthy {
		t.Error("expected autotron to be healthy")
	}
	if !statuses["jsrecon"].Healthy {
		t.Error("expected jsrecon to be healthy")
	}
	if !u.IsHealthy("autotron") {
		t.Error("IsHealthy should return true for autotron")
	}
}

func TestUpstreamHealth_UnhealthyUpstream(t *testing.T) {
	// Mock server that returns errors.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()

	u := NewUpstreamHealth(server.URL)
	u.interval = 100 * time.Millisecond
	u.Start()
	defer u.Stop()

	time.Sleep(200 * time.Millisecond)

	if u.IsHealthy("autotron") {
		t.Error("expected autotron to be unhealthy")
	}
	if u.IsHealthy("jsrecon") {
		t.Error("expected jsrecon to be unhealthy")
	}

	statuses := u.StatusAll()
	if statuses["autotron"].Error == "" {
		t.Error("expected error message for unhealthy autotron")
	}
}

func TestUpstreamHealth_UnreachableUpstream(t *testing.T) {
	// Use a URL that doesn't exist.
	u := NewUpstreamHealth("http://127.0.0.1:1")
	u.interval = 100 * time.Millisecond
	u.Start()
	defer u.Stop()

	time.Sleep(200 * time.Millisecond)

	if u.IsHealthy("autotron") {
		t.Error("expected autotron to be unhealthy when unreachable")
	}
}
