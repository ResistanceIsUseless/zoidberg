// signals.go — Tier-2 graph signal extraction.
//
// After Tier-1 deterministic chains finish, the dispatcher queries
// Neo4j for actionable context: URLs the recon surfaced, the open
// services portscan discovered, and the findings either layer
// already produced. These signals are handed to the Tier-2 proposer
// (typically an LLM) so it can pick technique-* chains and synthesize
// their inputs from real recon evidence rather than guessing.
//
// Why we read back from Neo4j instead of inspecting Tier-1's in-memory
// Result.Steps: the graph is the source of truth and already
// canonicalizes everything the parsers emit. Reusing it means Tier 2
// works identically whether Tier-1 just ran or signals accumulated
// over multiple prior sessions. It also keeps the dispatcher honest
// — if the graph doesn't have it, Tier 2 can't act on it, and the
// operator has a single place to look when the LLM proposed nothing.
//
// Scope filter: we restrict signals to the engagement target via
// host-suffix matching. ListURLs / ListServices return everything in
// the graph; without filtering, a pentest of cbord.com would see
// URLs from last week's example.com run and propose chains against
// the wrong host. The filter is suffix-based (not equality) so
// api.cbord.com and admin.cbord.com both match target=cbord.com.

package dispatcher

import (
	"context"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/resistanceisuseless/autotron/graph"
)

// Signals is the structured Neo4j snapshot handed to the Tier-2
// proposer. All slices are bounded (see GatherSignals limit) and
// post-filtered to the engagement target so a long-running graph
// doesn't drown the proposer in noise from prior sessions.
type Signals struct {
	// Target is the engagement target (echoed for proposer context).
	Target string

	// URLs are HTTP endpoints discovered by Tier-1 recon, filtered
	// to those whose host matches the target. Sorted by interest
	// (auth/admin/api paths first) to bias short-list selection.
	URLs []URLSignal

	// Services are open ports discovered by the portscan chain,
	// filtered to the target. Includes web (80/443/8080/8443) but
	// the proposer is expected to focus on non-web for technique
	// chain selection (e.g. SSH banner → service-specific checks).
	Services []ServiceSignal

	// Findings are recent FindingSummary records from the graph,
	// regardless of source chain. Lets the proposer prioritize
	// validation chains for unverified high-severity items.
	Findings []graph.FindingSummary

	// Technologies are product+version pairs surfaced by httpx
	// -tech-detect on URLs whose host matches the engagement
	// target. THIS IS WHAT TIER-2 KEYS CVE LOOKUPS OFF — without
	// it, the proposer sees only opaque URLs and Services and
	// correctly concludes there's nothing to match a CVE against,
	// even when the recon clearly identified e.g. "Jenkins
	// 2.541.2" running on a host in scope. We pull these via a
	// dedicated graph query (TechnologiesByDomain) because the
	// Technology label is shared across engagements and a global
	// list would leak unrelated targets' tech into the prompt.
	Technologies []TechSignal
}

// TechSignal carries the bare minimum a CVE-matching proposer
// needs: the technology name+version and the URLs/hosts running it.
// The Hosts slice is what the proposer uses to fill chain inputs
// (`url:` for technique-jwt, `target:` for validate-*, etc.). The
// URLs slice is sample-capped server-side so prompt size stays
// bounded regardless of how many endpoints run the same product.
type TechSignal struct {
	Name    string   // e.g. "Jenkins:2.541.2" (http_probe encodes version into name)
	Version string   // when the parser separated them; often empty
	Hosts   []string // FQDNs running this technology
	URLs    []string // sample URL nodes for proposer anchoring (up to 5)
}

// URLSignal carries the URL properties Tier-2 cares about. We
// deliberately keep this narrower than graph.URLView — the proposer
// doesn't need favicon hashes or content length, and a fat struct
// wastes prompt tokens when this gets serialized.
type URLSignal struct {
	URL            string
	Host           string
	Title          string
	Server         string
	StatusCode     int64
	HasQueryParams bool
	// PathHints are normalized substring matches against well-known
	// auth/API/admin patterns. Lets the proposer (or a simple
	// pre-filter) reason about URL purpose without re-parsing.
	PathHints []string
}

// ServiceSignal mirrors URLSignal: trimmed to the fields a technique
// proposer needs. Banner + Product + Version are kept because they
// drive non-HTTP technique selection (e.g., "Redis 6.x → unauth
// access check").
type ServiceSignal struct {
	FQDN    string
	Port    int64
	Product string
	Version string
	TLS     bool
	Server  string
	Banner  string
}

// GatherSignals reads Neo4j post-Tier-1 and assembles signals for
// the Tier-2 proposer. The limit bounds URLs and Services
// independently to keep prompt size predictable.
//
// Failure modes: if any individual query errors, we keep what we
// have and return the partial Signals with the error. Callers can
// proceed with degraded signals (Tier 2 still runs) or short-circuit.
// This mirrors the rest of the dispatcher's fail-open posture.
func GatherSignals(ctx context.Context, gc *graph.Client, target string, limit int) (Signals, error) {
	sigs := Signals{Target: target}
	if gc == nil {
		return sigs, fmt.Errorf("gather signals: graph client is nil")
	}
	if limit <= 0 {
		limit = 50
	}
	host := normalizeSignalHost(target)

	// ListURLs is called with a larger fetch budget than the caller's
	// limit because we post-filter by host suffix. Without overshoot,
	// a graph dominated by other targets would yield zero results
	// after filtering. The 4x multiplier is a heuristic — generous
	// enough to find target URLs but bounded so we don't pull the
	// entire URL table for a 2-URL match.
	urlRaw, urlErr := gc.ListURLs(ctx, limit*4)
	if urlErr == nil {
		for _, u := range urlRaw {
			if !hostMatchesTarget(u.Host, host) {
				continue
			}
			sigs.URLs = append(sigs.URLs, URLSignal{
				URL:            u.URL,
				Host:           u.Host,
				Title:          u.Title,
				StatusCode:     u.StatusCode,
				HasQueryParams: urlHasQuery(u.URL),
				PathHints:      pathHints(u.URL),
			})
			if len(sigs.URLs) >= limit {
				break
			}
		}
		sortURLSignals(sigs.URLs)
	}

	svcRaw, svcErr := gc.ListServices(ctx, limit*4)
	if svcErr == nil {
		for _, s := range svcRaw {
			if !hostMatchesTarget(s.DNSName, host) && !hostMatchesTarget(extractFQDN(s.Service), host) {
				continue
			}
			fqdn := s.DNSName
			if fqdn == "" {
				fqdn = extractFQDN(s.Service)
			}
			sigs.Services = append(sigs.Services, ServiceSignal{
				FQDN:    fqdn,
				Port:    s.Port,
				Product: s.Product,
				Version: s.Version,
				TLS:     s.TLS,
				Server:  s.Server,
				Banner:  s.Banner,
			})
			if len(sigs.Services) >= limit {
				break
			}
		}
	}

	// Findings are unscoped at the graph layer (TopFindings doesn't
	// take a target arg). We post-filter by checking whether any
	// asset matches the host. Loose-match is fine here — false
	// positives just give the proposer extra context.
	if fs, ferr := gc.TopFindings(ctx, limit); ferr == nil {
		for _, f := range fs {
			if !findingMatchesTarget(f, host) {
				continue
			}
			sigs.Findings = append(sigs.Findings, f)
		}
	}

	// Technologies — pulled via a scoped query so the global
	// Technology label doesn't leak prior engagements into the
	// prompt. This is the highest-value signal for the CVE-lookup
	// proposer; without it, Tier-2 has essentially no anchor for
	// matching known vulnerabilities to discovered services.
	var techErr error
	if techs, terr := gc.TechnologiesByDomain(ctx, host, limit); terr == nil {
		for _, t := range techs {
			sigs.Technologies = append(sigs.Technologies, TechSignal{
				Name:    t.Name,
				Version: t.Version,
				Hosts:   t.Hosts,
				URLs:    t.URLs,
			})
		}
	} else {
		techErr = terr
	}

	// Aggregate any individual error into a single non-fatal return
	// — partial signals are usable, the proposer just gets less
	// context.
	var errs []string
	if urlErr != nil {
		errs = append(errs, fmt.Sprintf("urls: %v", urlErr))
	}
	if svcErr != nil {
		errs = append(errs, fmt.Sprintf("services: %v", svcErr))
	}
	if techErr != nil {
		errs = append(errs, fmt.Sprintf("technologies: %v", techErr))
	}
	if len(errs) > 0 {
		return sigs, fmt.Errorf("gather signals partial: %s", strings.Join(errs, "; "))
	}
	return sigs, nil
}

// pathHints scans the URL path for well-known segments that
// suggest a technique chain. Matching is segment-based (split on
// "/") to avoid substring-overlap false positives: a path like
// /oauth/authorize would otherwise also match the token "auth"
// because "auth" is a substring of "oauth". With segment matching,
// "oauth" matches the /oauth/ segment but "auth" doesn't (unless
// the path literally contains a /auth/ segment).
//
// Returned in stable order with no duplicates. The hint list is
// intentionally short — Tier 2's proposer is the LLM, this just
// makes its job easier (and gives rule-based fallbacks something
// to grep).
var pathHintTokens = []string{
	"oauth", "openid", "saml", "sso", "jwt",
	"login", "signin", "auth", "token",
	"admin", "api", "graphql", "swagger",
	"upload", "redirect", "callback",
}

func pathHints(rawURL string) []string {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return nil
	}
	path := strings.ToLower(parsed.Path)
	if path == "" || path == "/" {
		return nil
	}
	// Build a set of path segments. We also include each segment's
	// "stem" — but exact match against the token list, not
	// substring — so /oauth/authorize matches "oauth" (segment) but
	// not "auth".
	segSet := make(map[string]bool)
	for _, seg := range strings.Split(path, "/") {
		seg = strings.TrimSpace(seg)
		if seg == "" {
			continue
		}
		segSet[seg] = true
	}
	seen := make(map[string]bool, len(pathHintTokens))
	var out []string
	for _, tok := range pathHintTokens {
		if seen[tok] {
			continue
		}
		if segSet[tok] {
			out = append(out, tok)
			seen[tok] = true
		}
	}
	return out
}

func urlHasQuery(rawURL string) bool {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	return parsed.RawQuery != ""
}

// normalizeSignalHost reduces a target string to a bare lowercase
// host. We deliberately don't share normalizeHost with
// internal/channel — the dispatcher package shouldn't import channel
// just to dedupe a six-line helper.
func normalizeSignalHost(target string) string {
	target = strings.TrimSpace(strings.ToLower(target))
	if target == "" {
		return ""
	}
	if strings.Contains(target, "://") {
		if u, err := url.Parse(target); err == nil && u.Host != "" {
			target = u.Host
		}
	}
	if i := strings.IndexByte(target, '/'); i >= 0 {
		target = target[:i]
	}
	if i := strings.IndexByte(target, ':'); i >= 0 {
		target = target[:i]
	}
	return target
}

// hostMatchesTarget is suffix-based so subdomains of the target
// match (api.cbord.com matches target=cbord.com) but unrelated
// hosts that happen to contain the substring don't (notcbord.com
// does NOT match cbord.com because of the dot boundary).
func hostMatchesTarget(host, target string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" || target == "" {
		return false
	}
	if host == target {
		return true
	}
	return strings.HasSuffix(host, "."+target)
}

func extractFQDN(service string) string {
	// ServiceView.Service is "fqdn:port". Strip the port.
	if i := strings.LastIndexByte(service, ':'); i >= 0 {
		return service[:i]
	}
	return service
}

func findingMatchesTarget(f graph.FindingSummary, target string) bool {
	if target == "" {
		return true
	}
	for _, a := range f.Assets {
		if hostMatchesTarget(a, target) {
			return true
		}
	}
	return false
}

// sortURLSignals biases URLs the proposer cares about most toward
// the front of the slice: auth/admin/api/oauth/saml path hints
// first, then anything else. Within each band we keep insertion
// order (which is graph-last-seen DESC). When the LLM has to pick
// 1-3 chains, putting interesting URLs first makes prompt
// truncation less painful.
func sortURLSignals(in []URLSignal) {
	priority := func(s URLSignal) int {
		if len(s.PathHints) > 0 {
			return 0
		}
		if s.HasQueryParams {
			return 1
		}
		return 2
	}
	sort.SliceStable(in, func(i, j int) bool {
		return priority(in[i]) < priority(in[j])
	})
}
