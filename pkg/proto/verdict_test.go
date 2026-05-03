package proto

import "testing"

func TestVerdictString(t *testing.T) {
	tests := []struct {
		v    Verdict
		want string
	}{
		{Allow, "allow"},
		{Deny, "deny"},
		{DryRunVerdict, "dry_run"},
		{Verdict(99), "unknown"},
	}
	for _, tt := range tests {
		if got := tt.v.String(); got != tt.want {
			t.Errorf("Verdict(%d).String() = %q, want %q", tt.v, got, tt.want)
		}
	}
}

func TestVerdictAllowed(t *testing.T) {
	tests := []struct {
		v    Verdict
		want bool
	}{
		{Allow, true},
		{Deny, false},
		{DryRunVerdict, true},
	}
	for _, tt := range tests {
		if got := tt.v.Allowed(); got != tt.want {
			t.Errorf("Verdict(%d).Allowed() = %v, want %v", tt.v, got, tt.want)
		}
	}
}
