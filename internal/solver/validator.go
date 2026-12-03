package solver

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/resistanceisuseless/autotron"
)

// Finding represents a potential vulnerability detected during a solver session.
type Finding struct {
	Class  string // xss, sqli, ssrf, rce, idor
	URL    string
	Param  string
	Method string
	Extra  map[string]string // additional inputs for the validator chain
}

// ValidatorResult holds the outcome of running a validator chain against a finding.
type ValidatorResult struct {
	Finding   Finding
	ChainName string
	Confirmed bool
	Result    autotron.Result
	Err       error
}

// ValidatorHook scans findings and runs matching validate-* chains to confirm them.
type ValidatorHook struct {
	ChainsDir string // directory containing validate-*.yaml chains
	ScopePath string
	Logger    *slog.Logger
}

// classToChain maps finding classes to validator chain filenames.
var classToChain = map[string]string{
	"xss":  "validate-xss.yaml",
	"sqli": "validate-sqli.yaml",
	"ssrf": "validate-ssrf.yaml",
	"rce":  "validate-rce.yaml",
	"idor": "validate-idor.yaml",
}

// Validate runs the appropriate validator chain for each finding.
// Findings without a matching chain are skipped.
func (vh *ValidatorHook) Validate(ctx context.Context, findings []Finding, target string) []ValidatorResult {
	log := vh.Logger
	if log == nil {
		log = slog.Default()
	}

	var results []ValidatorResult

	for _, f := range findings {
		chainFile, ok := classToChain[strings.ToLower(f.Class)]
		if !ok {
			log.Info("no validator chain for class", "class", f.Class)
			continue
		}

		chainPath := filepath.Join(vh.ChainsDir, chainFile)
		if _, err := os.Stat(chainPath); err != nil {
			log.Info("validator chain not found", "path", chainPath)
			continue
		}

		chain, err := autotron.LoadChain(chainPath)
		if err != nil {
			log.Warn("failed to load validator chain", "path", chainPath, "error", err)
			results = append(results, ValidatorResult{Finding: f, ChainName: chainFile, Err: err})
			continue
		}

		// Build inputs from finding.
		inputs := map[string]string{
			"url":   f.URL,
			"param": f.Param,
		}
		if f.Method != "" {
			inputs["method"] = f.Method
		}
		for k, v := range f.Extra {
			inputs[k] = v
		}

		log.Info("running validator",
			"chain", chainFile,
			"class", f.Class,
			"url", f.URL,
			"param", f.Param,
		)

		runner := &autotron.Runner{
			Logger:     log,
			ApprovalFn: autotron.AutoApproveAll(), // validators run unattended
		}

		result, err := runner.Run(ctx, chain, target, inputs)

		vr := ValidatorResult{
			Finding:   f,
			ChainName: chainFile,
			Result:    result,
			Err:       err,
		}

		// Determine if finding is confirmed based on chain results.
		if err == nil {
			vr.Confirmed = assessValidation(result)
		}

		results = append(results, vr)

		if vr.Confirmed {
			log.Info("finding CONFIRMED", "class", f.Class, "url", f.URL)
		} else if err != nil {
			log.Warn("validator failed", "class", f.Class, "error", err)
		} else {
			log.Info("finding not confirmed", "class", f.Class, "url", f.URL)
		}
	}

	return results
}

func loadValidationFindings(cfg Config, log *slog.Logger) []Finding {
	if len(cfg.Findings) > 0 {
		return cfg.Findings
	}
	if cfg.AuditDir == "" {
		return nil
	}

	findings, err := readAuditFindings(cfg.AuditDir, log)
	if err != nil {
		log.Warn("failed to read solver findings for validation", "error", err)
	}
	return findings
}

func mergeFindings(existing, additional []Finding) []Finding {
	merged := make([]Finding, 0, len(existing)+len(additional))
	seen := make(map[string]struct{}, len(existing)+len(additional))
	add := func(finding Finding) {
		key := strings.ToLower(finding.Class) + "\x00" +
			finding.URL + "\x00" +
			finding.Param + "\x00" +
			strings.ToUpper(finding.Method)
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		merged = append(merged, finding)
	}
	for _, finding := range existing {
		add(finding)
	}
	for _, finding := range additional {
		add(finding)
	}
	return merged
}

func readAuditFindings(auditDir string, log *slog.Logger) ([]Finding, error) {
	if log == nil {
		log = slog.Default()
	}
	if auditDir == "" {
		return nil, nil
	}

	path := filepath.Join(auditDir, "findings.jsonl")
	file, err := os.Open(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	defer file.Close()

	findings := make([]Finding, 0)
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64*1024), 10*1024*1024)
	lineNumber := 0
	for scanner.Scan() {
		lineNumber++
		var record struct {
			Class       string `json:"class"`
			URL         string `json:"url"`
			Target      string `json:"target"`
			Param       string `json:"param"`
			Parameter   string `json:"parameter"`
			Method      string `json:"method"`
			VRTCategory string `json:"vrt_category"`
		}
		if err := json.Unmarshal(scanner.Bytes(), &record); err != nil {
			log.Warn("skipping malformed solver finding record",
				"path", path, "line", lineNumber, "error", err)
			continue
		}

		class := validationClass(record.Class, record.VRTCategory)
		target := record.URL
		if target == "" {
			target = record.Target
		}
		param := record.Param
		if param == "" {
			param = record.Parameter
		}
		if class == "" || target == "" {
			log.Debug("skipping finding without a supported class or target",
				"path", path, "line", lineNumber,
				"class", record.Class, "vrt_category", record.VRTCategory)
			continue
		}
		findings = append(findings, Finding{
			Class:  class,
			URL:    target,
			Param:  param,
			Method: record.Method,
		})
	}
	if err := scanner.Err(); err != nil {
		return findings, fmt.Errorf("read %s: %w", path, err)
	}
	return findings, nil
}

func validationClass(class, vrtCategory string) string {
	normalize := func(value string) string {
		value = strings.ToLower(strings.TrimSpace(value))
		switch value {
		case "cross site scripting", "cross-site scripting", "cross_site_scripting":
			return "xss"
		case "sql injection", "sql-injection", "sql_injection":
			return "sqli"
		case "server-side request forgery", "server side request forgery":
			return "ssrf"
		case "remote code execution", "remote-code-execution":
			return "rce"
		case "insecure direct object reference":
			return "idor"
		}
		if _, ok := classToChain[value]; ok {
			return value
		}
		return ""
	}

	if normalized := normalize(class); normalized != "" {
		return normalized
	}
	if normalized := normalize(vrtCategory); normalized != "" {
		return normalized
	}

	words := strings.FieldsFunc(strings.ToLower(vrtCategory), func(r rune) bool {
		return !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9')
	})
	for _, word := range words {
		if _, ok := classToChain[word]; ok {
			return word
		}
	}
	joined := strings.Join(words, "_")
	switch {
	case strings.Contains(joined, "cross_site_scripting"):
		return "xss"
	case strings.Contains(joined, "sql_injection"):
		return "sqli"
	case strings.Contains(joined, "remote_code_execution"):
		return "rce"
	case strings.Contains(joined, "insecure_direct_object_reference"):
		return "idor"
	default:
		return ""
	}
}

// assessValidation checks validator chain results to determine if a finding is confirmed.
// Currently checks: all steps completed (no errors, no skips), and at least one
// step had captured data indicating positive match.
func assessValidation(r autotron.Result) bool {
	if len(r.Steps) == 0 {
		return false
	}

	allCompleted := true
	hasCapturedData := false

	for _, sr := range r.Steps {
		if sr.Err != nil || sr.Skipped {
			allCompleted = false
		}
		if len(sr.Captured) > 0 {
			hasCapturedData = true
		}
	}

	return allCompleted && hasCapturedData
}

// FormatValidatorResults renders validator results as markdown.
func FormatValidatorResults(results []ValidatorResult) string {
	if len(results) == 0 {
		return "No findings to validate.\n"
	}

	var b strings.Builder
	confirmed := 0
	for _, vr := range results {
		if vr.Confirmed {
			confirmed++
		}
	}

	fmt.Fprintf(&b, "## Validation Results\n\n")
	fmt.Fprintf(&b, "**Findings tested:** %d | **Confirmed:** %d\n\n", len(results), confirmed)
	fmt.Fprintf(&b, "| Class | URL | Param | Status | Chain |\n")
	fmt.Fprintf(&b, "|-------|-----|-------|--------|-------|\n")

	for _, vr := range results {
		status := "Not confirmed"
		if vr.Confirmed {
			status = "**CONFIRMED**"
		} else if vr.Err != nil {
			status = fmt.Sprintf("Error: %s", truncate(vr.Err.Error(), 40))
		}
		url := vr.Finding.URL
		if len(url) > 50 {
			url = url[:47] + "..."
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n",
			vr.Finding.Class, url, vr.Finding.Param, status, vr.ChainName)
	}

	return b.String()
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n-3] + "..."
	}
	return s
}
