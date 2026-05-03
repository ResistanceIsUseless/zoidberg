package audit

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
)

// computeHash serializes the event (excluding the "hash" field) to
// sorted-key JSON and returns "sha256:<hex>".
func computeHash(e Event) string {
	// Marshal to JSON, then to map to get sorted keys without "hash".
	raw, err := json.Marshal(e)
	if err != nil {
		return ""
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return ""
	}
	delete(m, "hash")

	sorted, err := json.Marshal(m)
	if err != nil {
		return ""
	}

	sum := sha256.Sum256(sorted)
	return fmt.Sprintf("sha256:%x", sum)
}

// HashArgs computes "sha256:<hex>" of arbitrary argument data.
// Useful for callers to populate Event.ArgsHash.
func HashArgs(args any) string {
	data, err := json.Marshal(args)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(data)
	return fmt.Sprintf("sha256:%x", sum)
}
