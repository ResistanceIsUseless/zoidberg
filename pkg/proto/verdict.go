package proto

// Verdict represents the outcome of a scope check.
type Verdict int

const (
	// Allow indicates the target is within scope.
	Allow Verdict = iota
	// Deny indicates the target is out of scope.
	Deny
	// DryRunVerdict indicates the target would be denied but dry_run mode is active.
	DryRunVerdict
)

// String returns the human-readable name of the verdict.
func (v Verdict) String() string {
	switch v {
	case Allow:
		return "allow"
	case Deny:
		return "deny"
	case DryRunVerdict:
		return "dry_run"
	default:
		return "unknown"
	}
}

// Allowed returns true if the verdict permits execution.
// Both Allow and DryRunVerdict are considered allowed.
func (v Verdict) Allowed() bool {
	return v == Allow || v == DryRunVerdict
}
