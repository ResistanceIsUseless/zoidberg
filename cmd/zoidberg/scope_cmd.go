package main

import (
	"context"
	"fmt"

	pkgscope "github.com/ResistanceIsUseless/zoidberg/pkg/scope"
)

// runScopeCheck loads a scope file and validates a target against it.
func runScopeCheck(scopePath, target string) error {
	if scopePath == "" {
		return fmt.Errorf("--scope is required")
	}
	if target == "" {
		return fmt.Errorf("target is required")
	}

	scope, err := pkgscope.Load(scopePath)
	if err != nil {
		return fmt.Errorf("load scope: %w", err)
	}

	ctx := context.Background()

	// Check basic scope.
	if err := scope.ValidateTarget(ctx, target); err != nil {
		fmt.Printf("DENY  %s\n", target)
		fmt.Printf("  Reason: %v\n", err)
		fmt.Printf("  Scope:  %s\n", scopePath)
		return nil
	}

	fmt.Printf("ALLOW  %s\n", target)
	fmt.Printf("  Scope: %s\n", scopePath)

	// Also check active permission.
	if err := scope.RequiresActive(ctx, target); err != nil {
		fmt.Printf("  Active scanning: DENIED (%v)\n", err)
	} else {
		fmt.Printf("  Active scanning: ALLOWED\n")
	}

	return nil
}
