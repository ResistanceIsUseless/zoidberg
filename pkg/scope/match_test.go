package scope

import "testing"

func TestExtractHost(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"example.com", "example.com"},
		{"https://example.com/path", "example.com"},
		{"http://example.com:8080/path", "example.com"},
		{"192.168.1.1:443", "192.168.1.1"},
		{"192.168.1.1", "192.168.1.1"},
		{"https://[::1]:443/path", "::1"},
	}
	for _, tt := range tests {
		if got := extractHost(tt.input); got != tt.want {
			t.Errorf("extractHost(%q) = %q, want %q", tt.input, got, tt.want)
		}
	}
}

func TestExtractPort(t *testing.T) {
	tests := []struct {
		input string
		want  int
	}{
		{"example.com", 0},
		{"example.com:443", 443},
		{"https://example.com:8080/path", 8080},
		{"192.168.1.1:80", 80},
		{"192.168.1.1", 0},
	}
	for _, tt := range tests {
		if got := extractPort(tt.input); got != tt.want {
			t.Errorf("extractPort(%q) = %d, want %d", tt.input, got, tt.want)
		}
	}
}

func TestDomainMatch(t *testing.T) {
	tests := []struct {
		pattern string
		value   string
		want    bool
	}{
		{"example.com", "example.com", true},
		{"example.com", "sub.example.com", true},
		{"example.com", "deep.sub.example.com", true},
		{"example.com", "notexample.com", false},
		{"example.com", "Example.Com", true},
		{"example.com", "https://sub.example.com/path", true},
		{"example.com", "other.com", false},
	}
	for _, tt := range tests {
		if got := domainMatch(tt.pattern, tt.value); got != tt.want {
			t.Errorf("domainMatch(%q, %q) = %v, want %v", tt.pattern, tt.value, got, tt.want)
		}
	}
}

func TestGlobMatch(t *testing.T) {
	tests := []struct {
		pattern string
		target  string
		want    bool
	}{
		{"*.example.com", "sub.example.com", true},
		{"*.example.com", "example.com", false},
		{"*.example.com", "https://sub.example.com/path", true},
		{"*.example.com", "other.com", false},
	}
	for _, tt := range tests {
		if got := globMatch(tt.pattern, tt.target); got != tt.want {
			t.Errorf("globMatch(%q, %q) = %v, want %v", tt.pattern, tt.target, got, tt.want)
		}
	}
}

func TestLooksLikeTarget(t *testing.T) {
	tests := []struct {
		input string
		want  bool
	}{
		{"https://example.com", true},
		{"http://example.com/path", true},
		{"192.168.1.1", true},
		{"10.0.0.0/8", true},
		{"example.com", true},
		{"sub.example.com", true},
		{"just-a-word", false},
		{"", false},
		{"  ", false},
		{"some text with spaces", false},
	}
	for _, tt := range tests {
		if got := LooksLikeTarget(tt.input); got != tt.want {
			t.Errorf("LooksLikeTarget(%q) = %v, want %v", tt.input, got, tt.want)
		}
	}
}
