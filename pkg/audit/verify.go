package audit

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
)

// Verify reads a JSONL audit file and checks hash chain integrity.
// Returns nil if all hashes are valid and properly chained.
// Returns an error identifying the first broken link.
func Verify(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("audit: open %s: %w", path, err)
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 1024*1024), 10*1024*1024)

	var prevHash string
	lineNum := 0

	for scanner.Scan() {
		lineNum++
		line := scanner.Bytes()

		var e Event
		if err := json.Unmarshal(line, &e); err != nil {
			return fmt.Errorf("audit: line %d: unmarshal: %w", lineNum, err)
		}

		// Check chain link.
		if e.PrevHash != prevHash {
			return fmt.Errorf("audit: line %d: prev_hash mismatch: got %q, want %q",
				lineNum, e.PrevHash, prevHash)
		}

		// Recompute hash.
		recordedHash := e.Hash
		computed := computeHash(e)
		if computed != recordedHash {
			return fmt.Errorf("audit: line %d: hash mismatch: recorded %q, computed %q",
				lineNum, recordedHash, computed)
		}

		prevHash = recordedHash
	}

	if err := scanner.Err(); err != nil {
		return fmt.Errorf("audit: scan: %w", err)
	}

	return nil
}
