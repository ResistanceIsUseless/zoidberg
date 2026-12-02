// chains_catalog.go — Tier-2 chain catalog + invocation validation.
//
// Tier-2 needs to (a) tell the proposer what chains are available
// and what inputs each requires, and (b) validate the proposer's
// chosen invocations before passing them to autotron.Runner.
//
// We reuse autotron.Chain rather than introducing a parallel
// ChainSpec type. autotron.LoadChain already parses the YAML and
// exposes Name, Description, Inputs map[string]string — exactly what
// the proposer needs. Wrapping that in a Catalog gives us a typed
// loader and keeps validation logic in one place.
//
// Validation rejects two failure modes:
//
//  1. Chain not in catalog (LLM hallucinated a name like
//     "technique-prototype-pollution" that doesn't exist).
//  2. Inputs missing keys the chain template references. We don't
//     enforce extra-keys-disallowed because chain templates can
//     ignore unknown inputs; adding strictness here would create
//     friction when chains grow new inputs.
//
// What we deliberately don't validate: input value shape (is "url"
// a real URL?). The chain's tool wrappers already fail loudly on
// malformed inputs, and over-validating here means every chain
// template change forces a dispatcher update.

package dispatcher

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/resistanceisuseless/autotron"
)

// Catalog is the set of chains the Tier-2 proposer can pick from.
// Keyed by chain name for O(1) lookup during validation. Order is
// preserved in the All() slice so the proposer sees them in a
// stable order (caller-provided sort).
type Catalog struct {
	byName map[string]autotron.Chain
	order  []string
}

// LoadCatalog scans chainsDir for chain YAMLs matching any of the
// supplied prefixes (e.g. "technique-", "validate-"), parses each
// via autotron.LoadChain, and returns the typed catalog. Missing
// files for a prefix are not an error — the catalog just ends up
// smaller. Malformed YAML is an error because that's a fixable bug
// the operator needs to see.
//
// Why prefix filtering: the autotron chains/ directory contains
// recon-* and scan-* chains that Tier-1 already dispatches
// deterministically; the Tier-2 proposer should not see them
// because it would re-propose recon after recon already ran.
// Restricting the catalog to technique-* and validate-* keeps the
// proposer focused on the layers it's responsible for.
func LoadCatalog(chainsDir string, prefixes ...string) (Catalog, error) {
	cat := Catalog{byName: make(map[string]autotron.Chain)}
	if chainsDir == "" {
		return cat, fmt.Errorf("catalog: chains dir required")
	}
	if len(prefixes) == 0 {
		return cat, fmt.Errorf("catalog: at least one prefix required")
	}

	// glob per prefix so a directory with hundreds of unrelated
	// YAMLs (validators, fixtures, future chain types) doesn't get
	// read for nothing.
	for _, prefix := range prefixes {
		matches, err := filepath.Glob(filepath.Join(chainsDir, prefix+"*.yaml"))
		if err != nil {
			return cat, fmt.Errorf("catalog glob %q: %w", prefix, err)
		}
		for _, path := range matches {
			c, err := autotron.LoadChain(path)
			if err != nil {
				return cat, fmt.Errorf("catalog load %s: %w", filepath.Base(path), err)
			}
			if _, dup := cat.byName[c.Name]; dup {
				// Duplicate chain names indicate someone copy-pasted
				// a YAML without updating the name field. Surface it
				// rather than silently dropping one.
				return cat, fmt.Errorf("catalog: duplicate chain name %q (from %s)", c.Name, filepath.Base(path))
			}
			cat.byName[c.Name] = c
			cat.order = append(cat.order, c.Name)
		}
	}
	return cat, nil
}

// All returns chains in the order LoadCatalog discovered them.
// Useful for prompt construction where stable ordering keeps LLM
// responses deterministic across runs.
func (c Catalog) All() []autotron.Chain {
	out := make([]autotron.Chain, 0, len(c.order))
	for _, name := range c.order {
		out = append(out, c.byName[name])
	}
	return out
}

// Get returns the chain with the given name and whether it was found.
func (c Catalog) Get(name string) (autotron.Chain, bool) {
	ch, ok := c.byName[name]
	return ch, ok
}

// Len reports the catalog size.
func (c Catalog) Len() int { return len(c.order) }

// ChainInvocation is what the Tier-2 proposer returns: a chain
// name plus the inputs to fill into that chain's template. We use
// the same name+inputs shape autotron.Runner.Run expects so the
// proposer's output threads straight into chain execution after
// validation.
type ChainInvocation struct {
	// Name is the chain name as it appears in the catalog (matches
	// the YAML's `name:` field, e.g. "technique-jwt"). Not the
	// filename.
	Name string
	// Inputs are the values the chain template will interpolate
	// (`{{ .Inputs.url }}` etc.). Missing required keys cause
	// Validate to reject the invocation. Optional keys (those with
	// a default in the chain template's `{{ if .Inputs.x }}` guard)
	// may be omitted.
	Inputs map[string]string
	// Reason is the proposer's free-text justification — surfaced
	// to the operator via an analysis event before execution so
	// they can see why each chain was chosen. Not used for any
	// control logic.
	Reason string
}

// Validate checks an invocation against the catalog. Returns nil
// if the chain exists and all required inputs are present. Required
// = "every key declared in the chain's inputs map" — autotron
// chains don't currently distinguish required from optional inputs
// in YAML, so we use presence-of-key as the contract. Templates
// with optional inputs use `{{ if .Inputs.foo }}` and missing keys
// just produce empty strings; validating those still ensures the
// proposer at least considered them.
//
// We deliberately accept empty string values: the proposer might
// legitimately want an empty input when the chain template guards
// against it. What we reject is missing keys, because that
// indicates the proposer didn't think about the input at all.
func (c Catalog) Validate(inv ChainInvocation) error {
	chain, ok := c.Get(inv.Name)
	if !ok {
		return fmt.Errorf("validate %q: chain not in catalog", inv.Name)
	}
	var missing []string
	for key := range chain.Inputs {
		if _, ok := inv.Inputs[key]; !ok {
			missing = append(missing, key)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("validate %q: missing required inputs: %s",
			inv.Name, strings.Join(missing, ", "))
	}
	return nil
}
