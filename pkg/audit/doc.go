// Package audit provides a hash-chained JSONL audit log for recording
// tool invocations, chain steps, scope checks, and model routing events
// across zoidberg, autotron, and fieldkit-mcp.
//
// Every event is appended to a daily log file with a SHA-256 hash linking
// it to the previous entry, forming a tamper-evident chain. Use Verify
// to check chain integrity.
package audit
