package main

import (
	"os"
	"path/filepath"
)

// resolveAutotronChainsDir finds the autotron chains directory by checking
// a set of candidate paths in order. If override is non-empty and exists,
// it is returned immediately. Returns ("", false) if no directory is found.
func resolveAutotronChainsDir(override string) (string, bool) {
	home, _ := os.UserHomeDir()
	gopath := os.Getenv("GOPATH")
	if gopath == "" && home != "" {
		gopath = filepath.Join(home, "go")
	}

	candidates := []string{
		override,
		"chains",
		"../autotron/chains",
	}
	if home != "" {
		candidates = append(candidates, filepath.Join(home, "Projects-Remote/autotron/chains"))
	}
	if gopath != "" {
		candidates = append(candidates, filepath.Join(gopath, "src", "github.com", "resistanceisuseless", "autotron", "chains"))
	}

	for _, c := range candidates {
		if c == "" {
			continue
		}
		if fi, err := os.Stat(c); err == nil && fi.IsDir() {
			return c, true
		}
	}
	return "", false
}

// countChainFiles returns the number of .yaml files in a directory.
func countChainFiles(dir string) int {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	count := 0
	for _, e := range entries {
		if !e.IsDir() && filepath.Ext(e.Name()) == ".yaml" {
			count++
		}
	}
	return count
}
