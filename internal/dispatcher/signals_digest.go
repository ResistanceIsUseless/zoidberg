// signals_digest.go — content-hash helper for the Tier-2/3 follow-up
// loop early-exit guard.
//
// Background: runFollowupIteration calls GatherSignals at the top of
// every iteration. If the signals returned in iteration N are
// identical to those returned in iteration N-1 — same URLs, same
// findings, same technologies — invoking the proposer again is
// guaranteed to produce either the same picks (which we'd dedup
// against `executed`) or hallucinated picks. Both outcomes waste
// model tokens and burn wall time. The digest lets the loop
// short-circuit cleanly with a "signals unchanged" stop reason.
//
// Why a hash and not deep equality: Signals contains slices of
// structs with map-typed evidence (graph.FindingSummary in
// particular). reflect.DeepEqual would work but is fragile across
// map iteration order; a stable canonical-string digest sidesteps
// that and gives us a 16-char identifier we can also log for
// debugging "why did the loop stop?" questions.
//
// What we hash: the parts of the snapshot that actually change as
// new chains run — finding IDs (the dispatcher's primary growth
// signal), URL strings, technology names, and service host:port
// pairs. We deliberately skip prompt-only fields (Title, Reason,
// Server) because their churn doesn't represent new actionable
// state for the proposer; including them would make the digest
// flap and disable the stop guard.

package dispatcher

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
)

// signalsDigest produces a short, deterministic identifier for the
// content of a Signals snapshot. Identical content → identical
// digest, regardless of slice ordering coming out of Neo4j.
//
// Empty Signals → empty digest (caller treats "" as "no prior
// snapshot to compare against", so iteration 1 always proceeds).
func signalsDigest(s Signals) string {
	parts := make([]string, 0, 64)

	// Findings drive the loop — capture-derived findings from
	// iteration N-1 are the precise reason iteration N might pick
	// a different chain. Hash by ID alone; the proposer doesn't
	// see severity churn in a way that affects pick stability
	// here.
	findingIDs := make([]string, 0, len(s.Findings))
	for _, f := range s.Findings {
		findingIDs = append(findingIDs, f.ID)
	}
	sort.Strings(findingIDs)
	parts = append(parts, "F:"+strings.Join(findingIDs, ","))

	// URL strings — recon chains can grow this set across
	// iterations (e.g. paramspider expanding from a base host).
	urls := make([]string, 0, len(s.URLs))
	for _, u := range s.URLs {
		urls = append(urls, u.URL)
	}
	sort.Strings(urls)
	parts = append(parts, "U:"+strings.Join(urls, ","))

	// Technology fingerprints — version bumps via re-tech-detect
	// or new techs surfaced by deeper crawl rounds matter.
	techs := make([]string, 0, len(s.Technologies))
	for _, t := range s.Technologies {
		techs = append(techs, t.Name+"@"+t.Version)
	}
	sort.Strings(techs)
	parts = append(parts, "T:"+strings.Join(techs, ","))

	// Service host:port pairs — naabu / uncover can discover new
	// services as iterations widen the surface.
	svcs := make([]string, 0, len(s.Services))
	for _, sv := range s.Services {
		svcs = append(svcs, fmt.Sprintf("%s:%d", sv.FQDN, sv.Port))
	}
	sort.Strings(svcs)
	parts = append(parts, "S:"+strings.Join(svcs, ","))

	if isEmptyDigest(parts) {
		return ""
	}

	h := sha256.Sum256([]byte(strings.Join(parts, "|")))
	return hex.EncodeToString(h[:])[:16]
}

// isEmptyDigest reports whether every digest section is the bare
// prefix (e.g. "F:") with no payload — i.e. all four signal
// categories returned zero items. We skip hashing in that case so
// "no signals at all" produces "" rather than a deterministic
// digest of empty strings; the loop driver special-cases empty.
func isEmptyDigest(parts []string) bool {
	for _, p := range parts {
		if i := strings.IndexByte(p, ':'); i >= 0 && len(p) > i+1 {
			return false
		}
	}
	return true
}
