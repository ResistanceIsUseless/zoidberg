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
	// Mock jsrecon server.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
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
	if len(statuses) != 1 {
		t.Fatalf("expected 1 service, got %d", len(statuses))
	}

	if !statuses["jsrecon"].Healthy {
		t.Error("expected jsrecon to be healthy")
	}
	if !u.IsHealthy("jsrecon") {
		t.Error("IsHealthy should return true for jsrecon")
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

	if u.IsHealthy("jsrecon") {
		t.Error("expected jsrecon to be unhealthy")
	}

	statuses := u.StatusAll()
	if statuses["jsrecon"].Error == "" {
		t.Error("expected error message for unhealthy jsrecon")
	}
}

func TestUpstreamHealth_UnreachableUpstream(t *testing.T) {
	// Use a URL that doesn't exist.
	u := NewUpstreamHealth("http://127.0.0.1:1")
	u.interval = 100 * time.Millisecond
	u.Start()
	defer u.Stop()

	time.Sleep(200 * time.Millisecond)

	if u.IsHealthy("jsrecon") {
		t.Error("expected jsrecon to be unhealthy when unreachable")
	}
}
