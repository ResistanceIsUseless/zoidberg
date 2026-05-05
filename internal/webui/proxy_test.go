package webui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

func TestNewStripProxy_RewritesPath(t *testing.T) {
	// Mock upstream.
	var gotPath string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	target, _ := url.Parse(upstream.URL)
	proxy := newStripProxy(target, "/api/asm/", "/api/")

	// Request /api/asm/summary → should forward to /api/summary.
	req := httptest.NewRequest("GET", "/api/asm/summary", nil)
	w := httptest.NewRecorder()
	proxy.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
	if gotPath != "/api/summary" {
		t.Errorf("expected upstream path /api/summary, got %s", gotPath)
	}
}

func TestNewStripProxy_JsreconPath(t *testing.T) {
	var gotPath string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{}`))
	}))
	defer upstream.Close()

	target, _ := url.Parse(upstream.URL)
	proxy := newStripProxy(target, "/api/jsrecon/", "/api/jsrecon/")

	req := httptest.NewRequest("GET", "/api/jsrecon/stats", nil)
	w := httptest.NewRecorder()
	proxy.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
	if gotPath != "/api/jsrecon/stats" {
		t.Errorf("expected upstream path /api/jsrecon/stats, got %s", gotPath)
	}
}

func TestNewStripProxy_UpstreamError(t *testing.T) {
	// Proxy to a non-existent host.
	target, _ := url.Parse("http://127.0.0.1:1")
	proxy := newStripProxy(target, "/api/asm/", "/api/")

	req := httptest.NewRequest("GET", "/api/asm/summary", nil)
	w := httptest.NewRecorder()
	proxy.ServeHTTP(w, req)

	if w.Code != http.StatusBadGateway {
		t.Errorf("expected 502, got %d", w.Code)
	}

	var body map[string]string
	json.NewDecoder(w.Body).Decode(&body)
	if body["error"] != "upstream unavailable" {
		t.Errorf("expected 'upstream unavailable' error, got %q", body["error"])
	}
}
