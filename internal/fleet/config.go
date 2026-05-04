package fleet

import (
	"fmt"
	"os"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// fleetYAML is the on-disk format for ~/.zoidberg/fleet.yaml.
type fleetYAML struct {
	Workers map[string]workerYAML `yaml:"workers"`
	Routing routingYAML           `yaml:"routing"`
}

type workerYAML struct {
	URL    string `yaml:"url"`
	Secret string `yaml:"secret"`
}

type routingYAML struct {
	ToolOverrides  map[string]string `yaml:"tool_overrides"`
	CategoryRoutes map[string]string `yaml:"category_routes"`
	Default        string            `yaml:"default"`
}

// envVarRe matches ${VAR_NAME} or $VAR_NAME patterns.
var envVarRe = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)`)

// LoadConfig reads fleet.yaml and returns a Policy and a map of workers.
func LoadConfig(path string) (*Policy, map[string]Worker, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, fmt.Errorf("read fleet config: %w", err)
	}

	// Expand environment variables in the YAML before parsing.
	expanded := expandEnvVars(string(data))

	var cfg fleetYAML
	if err := yaml.Unmarshal([]byte(expanded), &cfg); err != nil {
		return nil, nil, fmt.Errorf("parse fleet config: %w", err)
	}

	policy := &Policy{
		ToolOverrides:  cfg.Routing.ToolOverrides,
		CategoryRoutes: cfg.Routing.CategoryRoutes,
		Default:        cfg.Routing.Default,
	}

	workers := make(map[string]Worker, len(cfg.Workers))
	for name, w := range cfg.Workers {
		if strings.TrimSpace(w.URL) == "" {
			continue
		}
		workers[name] = &HTTPWorker{
			URL:    w.URL,
			Secret: []byte(w.Secret),
		}
	}

	return policy, workers, nil
}

// expandEnvVars replaces ${VAR} and $VAR with their environment values.
func expandEnvVars(s string) string {
	return envVarRe.ReplaceAllStringFunc(s, func(match string) string {
		// Extract variable name from either ${VAR} or $VAR form.
		name := match
		if strings.HasPrefix(name, "${") {
			name = name[2 : len(name)-1]
		} else {
			name = name[1:]
		}
		if val, ok := os.LookupEnv(name); ok {
			return val
		}
		return match // leave as-is if not set
	})
}
