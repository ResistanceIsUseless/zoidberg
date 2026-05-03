// Package scope parses engagement scope YAML files and validates targets
// against them. It is the canonical scope enforcement package used by
// zoidberg, autotron, and fieldkit-mcp.
//
// Scope files define allowed domains, CIDRs, excluded targets, port
// restrictions, and active-scanning gates. The deny list always takes
// precedence over the allow list.
package scope
