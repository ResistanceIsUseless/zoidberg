package tools

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"sync"
)

// ── Extracted finding ──────────────────────────────────────────────────────

// regexCache provides thread-safe caching for compiled regex patterns.
var regexCache = struct {
	sync.RWMutex
	m map[string]*regexp.Regexp
}{m: make(map[string]*regexp.Regexp)}

// cachedCompile returns a compiled regex, caching it for future calls.
func cachedCompile(pattern string) (*regexp.Regexp, error) {
	regexCache.RLock()
	if re, ok := regexCache.m[pattern]; ok {
		regexCache.RUnlock()
		return re, nil
	}
	regexCache.RUnlock()

	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil, err
	}

	regexCache.Lock()
	regexCache.m[pattern] = re
	regexCache.Unlock()
	return re, nil
}

// Pre-compiled regexes for frequently-used patterns.
var (
	jsURLPattern  = regexp.MustCompile(`(?i)(?:src|href)\s*=\s*["']([^"']*\.js(?:\?[^"']*)?)["']`)
	hiddenFieldRe = regexp.MustCompile(`(?i)<input[^>]*type\s*=\s*["']hidden["'][^>]*>`)
	nameAttrRe    = regexp.MustCompile(`(?i)name\s*=\s*["']([^"']*)["']`)
	valueAttrRe   = regexp.MustCompile(`(?i)value\s*=\s*["']([^"']*)["']`)
	formActionRe  = regexp.MustCompile(`(?i)<form[^>]*action\s*=\s*["']([^"']*)["'][^>]*>`)
)

// ParsedFinding is a single piece of intelligence extracted from tool output.
type ParsedFinding struct {
	EntityType string            `json:"entity_type"`
	Value      string            `json:"value"`
	Confidence string            `json:"confidence,omitempty"` // high, medium, low
	Severity   string            `json:"severity,omitempty"`   // critical/high/medium/low/info
	Metadata   map[string]string `json:"metadata,omitempty"`
	SourceTool string            `json:"source_tool"`
	StoreAs    string            `json:"store_as,omitempty"` // "" = finding, "metadata" = session metadata, "severity" = severity tag
}

// ── Parser engine ──────────────────────────────────────────────────────────

// ParserEngine runs YAML-defined extractors against raw tool output.
type ParserEngine struct{}

// NewParserEngine creates a parser engine.
func NewParserEngine() *ParserEngine {
	return &ParserEngine{}
}

// Extract runs all enabled extractors from the manifest against the run result
// and returns deduplicated findings. Processes both stdout and stderr.
func (p *ParserEngine) Extract(manifest *ToolManifest, result *RunResult) []ParsedFinding {
	if manifest == nil {
		return nil
	}
	if len(result.Stdout) == 0 && len(result.Stderr) == 0 {
		return nil
	}

	var findings []ParsedFinding

	// Process both stdout and stderr — many tools output findings to stderr.
	sources := [][]byte{result.Stdout}
	if len(result.Stderr) > 0 {
		sources = append(sources, result.Stderr)
	}

	for _, raw := range sources {
		if len(raw) == 0 {
			continue
		}

		format := manifest.Parsing.Format

		for name, ext := range manifest.Parsing.Extractors {
			if !ext.Enabled {
				continue
			}

			// Skip the special "custom" key — handled below.
			if name == "custom" {
				continue
			}

			// Skip severity extractors — handled by propagateSeverity post-processing.
			if ext.StoreAs == "severity" {
				continue
			}

			var extracted []ParsedFinding

			switch {
			case len(ext.EntityMappings) > 0:
				extracted = p.extractEntityMappings(raw, format, &ext, manifest.Name)
			case ext.JSONPath != "" && ext.EntityType != "":
				extracted = p.extractJSONPath(raw, format, &ext, manifest.Name)
			case ext.JSONPath != "" && ext.StoreAs == "metadata":
				extracted = p.extractMetadata(raw, format, &ext, manifest.Name)
			case ext.JSONFilter != "" && ext.StoreAs == "metadata":
				extracted = p.extractFilterMetadata(raw, format, &ext, manifest.Name)
			case len(ext.Interesting) > 0:
				extracted = p.extractHeaders(raw, format, &ext, manifest.Name)
			case ext.ExtractJSURLs:
				extracted = p.extractJSURLs(raw, format, manifest.Name)
			case len(ext.InlinePatterns) > 0:
				extracted = p.extractInlinePatterns(raw, format, &ext, manifest.Name)
			case ext.HiddenFields:
				extracted = p.extractForms(raw, format, &ext, manifest.Name)
			case ext.JSONPath != "":
				extracted = p.extractJSONPathGeneric(raw, format, &ext, manifest.Name)
			}

			if ext.Deduplicate {
				extracted = deduplicate(extracted)
			}
			if ext.Normalize != "" {
				extracted = normalize(extracted, ext.Normalize)
			}

			findings = append(findings, extracted...)
		}

		// Process custom extractors — only from extractors that have
		// Custom entries, but skip the "custom" key which is handled separately.
		for name, ext := range manifest.Parsing.Extractors {
			if !ext.Enabled || name == "custom" {
				continue
			}
			for _, custom := range ext.Custom {
				extracted := p.extractCustom(raw, format, &custom, manifest.Name)
				findings = append(findings, extracted...)
			}
		}

		// Also check top-level custom extractors (some manifests put custom at root of extractors).
		if customExt, ok := manifest.Parsing.Extractors["custom"]; ok && customExt.Enabled {
			for _, custom := range customExt.Custom {
				extracted := p.extractCustom(raw, format, &custom, manifest.Name)
				findings = append(findings, extracted...)
			}
		}
	}

	// Global dedup.
	findings = deduplicate(findings)

	// Post-process: propagate severity from store_as="severity" extractors.
	// Severity extractors produce per-line values that should be attached to
	// sibling entity findings from the same JSONL record rather than stored
	// as separate findings. We re-scan the raw output to build a
	// value→severity map, then apply it and remove the severity-only findings.
	findings = p.propagateSeverity(manifest, findings, result)

	return findings
}

// propagateSeverity re-scans raw output looking for severity extractors
// (store_as="severity"). For each JSONL line, it extracts the severity value
// and all entity values produced by other extractors. It then builds a map
// from entity value → severity, and applies that severity to matching findings.
// Severity-only findings (StoreAs=="severity") are removed from the result.
func (p *ParserEngine) propagateSeverity(manifest *ToolManifest, findings []ParsedFinding, result *RunResult) []ParsedFinding {
	if manifest == nil {
		return findings
	}

	// Find severity extractors.
	var sevExtractors []ExtractorConfig
	var entityExtractors []ExtractorConfig
	for name, ext := range manifest.Parsing.Extractors {
		if !ext.Enabled || name == "custom" {
			continue
		}
		if ext.StoreAs == "severity" {
			sevExtractors = append(sevExtractors, ext)
		} else if ext.EntityType != "" && ext.JSONPath != "" && ext.StoreAs != "metadata" {
			entityExtractors = append(entityExtractors, ext)
		}
	}

	if len(sevExtractors) == 0 {
		return findings
	}

	// Build value → severity map by scanning each JSONL line.
	valueSev := make(map[string]string)
	sources := [][]byte{result.Stdout}
	if len(result.Stderr) > 0 {
		sources = append(sources, result.Stderr)
	}

	format := manifest.Parsing.Format
	for _, raw := range sources {
		if len(raw) == 0 {
			continue
		}
		lines := splitLines(raw, format)
		for _, line := range lines {
			var obj map[string]interface{}
			if err := json.Unmarshal(line, &obj); err != nil {
				continue
			}

			// Extract severity from this line.
			var sev string
			for _, se := range sevExtractors {
				val := jsonGet(obj, se.JSONPath)
				if val != "" {
					sev = strings.ToLower(val)
					break
				}
			}
			if sev == "" {
				continue
			}

			// Extract entity values from this same line using entity extractors.
			for _, ee := range entityExtractors {
				val := jsonGet(obj, ee.JSONPath)
				if val != "" {
					valueSev[val] = sev
				}
			}

			// Also check entity_mappings extractors for values from this line.
			for _, ext := range manifest.Parsing.Extractors {
				if !ext.Enabled || len(ext.EntityMappings) == 0 {
					continue
				}
				for _, mapping := range ext.EntityMappings {
					if mapping.EntityType == "" {
						continue
					}
					val := jsonGet(obj, mapping.Field)
					if val != "" {
						valueSev[val] = sev
					}
				}
			}
		}
	}

	if len(valueSev) == 0 {
		return findings
	}

	// Apply severity to matching findings and remove severity-only entries.
	var result2 []ParsedFinding
	for _, f := range findings {
		if f.StoreAs == "severity" {
			continue // drop severity-only findings
		}
		if sev, ok := valueSev[f.Value]; ok {
			f.Severity = sev
		}
		result2 = append(result2, f)
	}

	return result2
}

// ── Extractor implementations ──────────────────────────────────────────────

// extractEntityMappings handles extractors with entity_mappings (subscope/webscope style).
// Metadata-only mappings (no entity_type) are aggregated onto sibling entity findings
// from the same record, rather than being dropped.
func (p *ParserEngine) extractEntityMappings(raw []byte, format string, ext *ExtractorConfig, tool string) []ParsedFinding {
	var findings []ParsedFinding
	records := p.resolveJSONRecords(raw, format, ext.JSONPath)

	for _, rec := range records {
		// First pass: collect metadata-only entries for this record.
		extraMeta := make(map[string]string)
		for _, mapping := range ext.EntityMappings {
			if mapping.EntityType == "" && mapping.MetadataKey != "" {
				val := jsonGet(rec, mapping.Field)
				if val != "" {
					extraMeta[mapping.MetadataKey] = val
				}
			}
		}

		// Second pass: create findings for entity mappings, attaching extra metadata.
		for _, mapping := range ext.EntityMappings {
			if mapping.EntityType == "" {
				continue // metadata-only, handled above
			}

			val := jsonGet(rec, mapping.Field)
			if val == "" {
				continue
			}

			f := ParsedFinding{
				EntityType: mapping.EntityType,
				Value:      val,
				SourceTool: tool,
				Confidence: mapping.Confidence,
				StoreAs:    ext.StoreAs,
			}

			// Build metadata from mapping's own key + sibling metadata.
			if mapping.MetadataKey != "" || len(extraMeta) > 0 {
				f.Metadata = make(map[string]string)
				// Attach sibling metadata.
				for k, v := range extraMeta {
					f.Metadata[k] = v
				}
				// Attach own metadata key if present.
				if mapping.MetadataKey != "" {
					f.Metadata[mapping.MetadataKey] = val
				}
			}

			if f.Confidence == "" {
				f.Confidence = cmp(ext.Confidence, "high")
			}
			findings = append(findings, f)
		}
	}

	return findings
}

// extractJSONPath extracts a single field as a single entity type.
func (p *ParserEngine) extractJSONPath(raw []byte, format string, ext *ExtractorConfig, tool string) []ParsedFinding {
	var findings []ParsedFinding
	values := p.resolveJSONValues(raw, format, ext.JSONPath)

	for _, val := range values {
		if val == "" {
			continue
		}
		findings = append(findings, ParsedFinding{
			EntityType: ext.EntityType,
			Value:      val,
			Confidence: cmp(ext.Confidence, "high"),
			SourceTool: tool,
		})
	}
	return findings
}

// extractJSONPathGeneric extracts JSON values without a predetermined entity type.
// Uses the extractor name or falls back to "unknown".
func (p *ParserEngine) extractJSONPathGeneric(raw []byte, format string, ext *ExtractorConfig, tool string) []ParsedFinding {
	var findings []ParsedFinding
	records := p.resolveJSONRecords(raw, format, ext.JSONPath)

	for _, rec := range records {
		// Just store the whole record as a JSON string value.
		data, err := json.Marshal(rec)
		if err != nil {
			continue
		}
		findings = append(findings, ParsedFinding{
			EntityType: cmp(ext.EntityType, "raw"),
			Value:      string(data),
			Confidence: cmp(ext.Confidence, "medium"),
			SourceTool: tool,
		})
	}
	return findings
}

// extractMetadata extracts a JSON object and stores it as session metadata.
func (p *ParserEngine) extractMetadata(raw []byte, format string, ext *ExtractorConfig, tool string) []ParsedFinding {
	records := p.resolveJSONRecords(raw, format, ext.JSONPath)
	if len(records) == 0 {
		return nil
	}

	data, err := json.Marshal(records[0])
	if err != nil {
		return nil
	}

	return []ParsedFinding{{
		EntityType: "metadata",
		Value:      string(data),
		SourceTool: tool,
		StoreAs:    "metadata",
	}}
}

// extractFilterMetadata applies a json_filter and stores result as metadata.
func (p *ParserEngine) extractFilterMetadata(raw []byte, format string, ext *ExtractorConfig, tool string) []ParsedFinding {
	lines := splitLines(raw, format)
	for _, line := range lines {
		var obj map[string]interface{}
		if err := json.Unmarshal(line, &obj); err != nil {
			continue
		}
		// Simple filter: "select(.type == \"summary\")" — parse the condition.
		if matchesFilter(obj, ext.JSONFilter) {
			// If we also have a json_path, extract that sub-field.
			var val interface{} = obj
			if ext.JSONPath != "" {
				val = jsonGetInterface(obj, ext.JSONPath)
				if val == nil {
					continue
				}
			}
			data, err := json.Marshal(val)
			if err != nil {
				continue
			}
			return []ParsedFinding{{
				EntityType: "metadata",
				Value:      string(data),
				SourceTool: tool,
				StoreAs:    "metadata",
			}}
		}
	}
	return nil
}

// extractHeaders filters response headers for interesting ones.
func (p *ParserEngine) extractHeaders(raw []byte, format string, ext *ExtractorConfig, tool string) []ParsedFinding {
	var findings []ParsedFinding
	lines := splitLines(raw, format)

	for _, line := range lines {
		var obj map[string]interface{}
		if err := json.Unmarshal(line, &obj); err != nil {
			continue
		}

		headers := jsonGetInterface(obj, ext.JSONPath)
		headerMap, ok := headers.(map[string]interface{})
		if !ok {
			continue
		}

		for hdr, val := range headerMap {
			hdrLower := strings.ToLower(hdr)
			for _, pattern := range ext.Interesting {
				if matchGlob(hdrLower, strings.ToLower(pattern)) {
					valStr := fmt.Sprintf("%v", val)
					findings = append(findings, ParsedFinding{
						EntityType: "header_pattern",
						Value:      hdr + ": " + valStr,
						Confidence: "medium",
						SourceTool: tool,
						Metadata:   map[string]string{"header": hdr, "value": valStr},
					})
					break
				}
			}
		}
	}

	return findings
}

// extractJSURLs pulls JavaScript file URLs from response bodies.
func (p *ParserEngine) extractJSURLs(raw []byte, format string, tool string) []ParsedFinding {
	var findings []ParsedFinding

	lines := splitLines(raw, format)
	for _, line := range lines {
		var obj map[string]interface{}
		if err := json.Unmarshal(line, &obj); err != nil {
			continue
		}
		body := jsonGet(obj, ".response.body")
		if body == "" {
			continue
		}
		matches := jsURLPattern.FindAllStringSubmatch(body, -1)
		for _, m := range matches {
			if len(m) > 1 && m[1] != "" {
				findings = append(findings, ParsedFinding{
					EntityType: "javascript_source",
					Value:      m[1],
					Confidence: "high",
					SourceTool: tool,
				})
			}
		}
	}
	return findings
}

// extractInlinePatterns searches response bodies for specific patterns.
func (p *ParserEngine) extractInlinePatterns(raw []byte, format string, ext *ExtractorConfig, tool string) []ParsedFinding {
	var findings []ParsedFinding
	lines := splitLines(raw, format)

	// Pre-compile patterns.
	compiled := make([]*regexp.Regexp, 0, len(ext.InlinePatterns))
	for _, pat := range ext.InlinePatterns {
		re, err := regexp.Compile("(?i)" + pat)
		if err != nil {
			continue
		}
		compiled = append(compiled, re)
	}

	for _, line := range lines {
		var obj map[string]interface{}
		if err := json.Unmarshal(line, &obj); err != nil {
			// Try raw text matching.
			lineStr := string(line)
			for _, re := range compiled {
				if match := re.FindString(lineStr); match != "" {
					findings = append(findings, ParsedFinding{
						EntityType: "pattern_match",
						Value:      match,
						Confidence: "medium",
						SourceTool: tool,
						Metadata:   map[string]string{"pattern": re.String()},
					})
				}
			}
			continue
		}

		body := jsonGet(obj, ".response.body")
		if body == "" {
			body = jsonGet(obj, ".body")
		}
		if body == "" {
			continue
		}

		for _, re := range compiled {
			matches := re.FindAllString(body, 10) // cap at 10 per pattern per line
			for _, match := range matches {
				findings = append(findings, ParsedFinding{
					EntityType: "pattern_match",
					Value:      match,
					Confidence: "medium",
					SourceTool: tool,
					Metadata:   map[string]string{"pattern": re.String()},
				})
			}
		}
	}

	return findings
}

// extractForms extracts HTML form data (hidden fields, action URLs).
func (p *ParserEngine) extractForms(raw []byte, format string, ext *ExtractorConfig, tool string) []ParsedFinding {
	var findings []ParsedFinding

	lines := splitLines(raw, format)
	for _, line := range lines {
		var obj map[string]interface{}
		if err := json.Unmarshal(line, &obj); err != nil {
			continue
		}
		body := jsonGet(obj, ext.JSONPath)
		if body == "" {
			body = jsonGet(obj, ".response.body")
		}
		if body == "" {
			continue
		}

		// Hidden fields.
		if ext.HiddenFields {
			hiddenMatches := hiddenFieldRe.FindAllString(body, -1)
			for _, hf := range hiddenMatches {
				nameMatch := nameAttrRe.FindStringSubmatch(hf)
				valueMatch := valueAttrRe.FindStringSubmatch(hf)
				name := ""
				value := ""
				if len(nameMatch) > 1 {
					name = nameMatch[1]
				}
				if len(valueMatch) > 1 {
					value = valueMatch[1]
				}
				if name != "" {
					findings = append(findings, ParsedFinding{
						EntityType: "hidden_field",
						Value:      name,
						Confidence: "high",
						SourceTool: tool,
						Metadata:   map[string]string{"name": name, "value": value},
					})
				}
			}
		}

		// Form actions as endpoints.
		if ext.ActionsAsEndpoints {
			actionMatches := formActionRe.FindAllStringSubmatch(body, -1)
			for _, m := range actionMatches {
				if len(m) > 1 && m[1] != "" {
					findings = append(findings, ParsedFinding{
						EntityType: "endpoint",
						Value:      m[1],
						Confidence: "medium",
						SourceTool: tool,
						Metadata:   map[string]string{"source": "form_action"},
					})
				}
			}
		}
	}

	return findings
}

// extractCustom runs a regex or json_filter custom extractor.
func (p *ParserEngine) extractCustom(raw []byte, format string, custom *CustomExtractor, tool string) []ParsedFinding {
	var findings []ParsedFinding

	if custom.Pattern != "" {
		// Regex-based custom extractor — runs against full raw output.
		re, err := regexp.Compile(custom.Pattern)
		if err != nil {
			return nil
		}
		matches := re.FindAllStringSubmatch(string(raw), -1)
		seen := make(map[string]bool)
		for _, groups := range matches {
			// Use the first capture group as the value if available,
			// otherwise fall back to the full match.
			val := groups[0]
			if len(groups) > 1 && groups[1] != "" {
				// Join all non-empty capture groups with ":" for composite values.
				// E.g., pattern with (protocol)(port) → "tcp:443"
				var parts []string
				for _, g := range groups[1:] {
					if g != "" {
						parts = append(parts, g)
					}
				}
				if len(parts) > 0 {
					val = strings.Join(parts, ":")
				}
			}

			if seen[val] {
				continue
			}
			seen[val] = true
			f := ParsedFinding{
				EntityType: custom.EntityType,
				Value:      val,
				Confidence: cmp(custom.Confidence, "medium"),
				SourceTool: tool,
			}
			if custom.MetadataKey != "" {
				f.Metadata = map[string]string{custom.MetadataKey: val}
			}
			findings = append(findings, f)
		}
	}

	if custom.JSONFilter != "" {
		// JSON filter custom extractor.
		lines := splitLines(raw, format)
		for _, line := range lines {
			var obj map[string]interface{}
			if err := json.Unmarshal(line, &obj); err != nil {
				continue
			}
			if matchesFilter(obj, custom.JSONFilter) {
				// Extract the main value — try common fields.
				val := jsonGet(obj, ".domain")
				if val == "" {
					val = jsonGet(obj, ".url")
				}
				if val == "" {
					val = jsonGet(obj, ".value")
				}
				if val == "" {
					data, _ := json.Marshal(obj)
					val = string(data)
				}

				f := ParsedFinding{
					EntityType: custom.EntityType,
					Value:      val,
					Confidence: cmp(custom.Confidence, "high"),
					SourceTool: tool,
				}
				if custom.MetadataKey != "" {
					f.Metadata = map[string]string{custom.MetadataKey: "true"}
				}
				findings = append(findings, f)
			}
		}
	}

	return findings
}

// ── JSON traversal helpers ─────────────────────────────────────────────────

// resolveJSONRecords returns all objects matched by a json_path across all lines.
func (p *ParserEngine) resolveJSONRecords(raw []byte, format string, jsonPath string) []map[string]interface{} {
	var records []map[string]interface{}
	lines := splitLines(raw, format)

	for _, line := range lines {
		var obj interface{}
		if err := json.Unmarshal(line, &obj); err != nil {
			continue
		}

		// Navigate the path.
		result := navigatePath(obj, jsonPath)
		switch v := result.(type) {
		case map[string]interface{}:
			records = append(records, v)
		case []interface{}:
			for _, item := range v {
				if m, ok := item.(map[string]interface{}); ok {
					records = append(records, m)
				}
			}
		}
	}

	return records
}

// resolveJSONValues returns all string values at a json_path across all lines.
func (p *ParserEngine) resolveJSONValues(raw []byte, format string, jsonPath string) []string {
	var values []string
	lines := splitLines(raw, format)

	for _, line := range lines {
		var obj interface{}
		if err := json.Unmarshal(line, &obj); err != nil {
			continue
		}
		result := navigatePath(obj, jsonPath)
		switch v := result.(type) {
		case string:
			values = append(values, v)
		case float64:
			values = append(values, fmt.Sprintf("%v", v))
		case []interface{}:
			for _, item := range v {
				values = append(values, fmt.Sprintf("%v", item))
			}
		case nil:
			// skip
		default:
			values = append(values, fmt.Sprintf("%v", v))
		}
	}

	return values
}

// navigatePath walks a JSON object following a dot-path like ".foo.bar[]" or ".foo.bar".
func navigatePath(obj interface{}, path string) interface{} {
	if path == "" || path == "." {
		return obj
	}

	// Strip leading dot.
	path = strings.TrimPrefix(path, ".")

	parts := splitPath(path)
	current := obj

	for _, part := range parts {
		if current == nil {
			return nil
		}

		// Handle array expansion: "foo[]"
		isArray := strings.HasSuffix(part, "[]")
		key := strings.TrimSuffix(part, "[]")

		if key != "" {
			m, ok := current.(map[string]interface{})
			if !ok {
				return nil
			}
			current = m[key]
		}

		if isArray {
			// Return the array (or flatten it if needed).
			if arr, ok := current.([]interface{}); ok {
				current = interface{}(arr)
			}
		}
	}

	return current
}

// splitPath splits "foo.bar[].baz" into ["foo", "bar[]", "baz"].
func splitPath(path string) []string {
	var parts []string
	var current strings.Builder

	for i := 0; i < len(path); i++ {
		if path[i] == '.' {
			if current.Len() > 0 {
				parts = append(parts, current.String())
				current.Reset()
			}
		} else {
			current.WriteByte(path[i])
		}
	}
	if current.Len() > 0 {
		parts = append(parts, current.String())
	}
	return parts
}

// jsonGet extracts a string value from a JSON object at a dot-path.
func jsonGet(obj map[string]interface{}, path string) string {
	result := navigatePath(obj, path)
	if result == nil {
		return ""
	}
	switch v := result.(type) {
	case string:
		return v
	case float64:
		return fmt.Sprintf("%v", v)
	default:
		return fmt.Sprintf("%v", v)
	}
}

// jsonGetInterface extracts any value from a JSON object at a dot-path.
func jsonGetInterface(obj map[string]interface{}, path string) interface{} {
	return navigatePath(obj, path)
}

// ── Line splitting ─────────────────────────────────────────────────────────

// splitLines breaks raw output into per-record chunks based on format.
func splitLines(raw []byte, format string) [][]byte {
	switch format {
	case "jsonl", "":
		// Default: each line is a separate JSON record.
		var lines [][]byte
		scanner := bufio.NewScanner(bytes.NewReader(raw))
		scanner.Buffer(make([]byte, 1024*1024), 10*1024*1024) // 10MB max line
		for scanner.Scan() {
			line := scanner.Bytes()
			if len(bytes.TrimSpace(line)) == 0 {
				continue
			}
			lineCopy := make([]byte, len(line))
			copy(lineCopy, line)
			lines = append(lines, lineCopy)
		}
		return lines

	case "json":
		// Whole output is one JSON blob.
		return [][]byte{raw}

	case "lines":
		// Plain text, one value per line (e.g. waybackurls output).
		var lines [][]byte
		scanner := bufio.NewScanner(bytes.NewReader(raw))
		scanner.Buffer(make([]byte, 1024*1024), 10*1024*1024)
		for scanner.Scan() {
			line := scanner.Bytes()
			trimmed := bytes.TrimSpace(line)
			if len(trimmed) == 0 {
				continue
			}
			lineCopy := make([]byte, len(trimmed))
			copy(lineCopy, trimmed)
			lines = append(lines, lineCopy)
		}
		return lines

	default:
		return [][]byte{raw}
	}
}

// ── Post-processing helpers ────────────────────────────────────────────────

// deduplicate removes findings with the same entity_type + value.
func deduplicate(findings []ParsedFinding) []ParsedFinding {
	seen := make(map[string]bool)
	var result []ParsedFinding
	for _, f := range findings {
		key := f.EntityType + "::" + f.Value
		if seen[key] {
			continue
		}
		seen[key] = true
		result = append(result, f)
	}
	return result
}

// normalize applies a normalization function to all finding values.
func normalize(findings []ParsedFinding, normalizer string) []ParsedFinding {
	for i := range findings {
		switch normalizer {
		case "strip_param_values":
			findings[i].Value = stripParamValues(findings[i].Value)
		case "lowercase":
			findings[i].Value = strings.ToLower(findings[i].Value)
		case "strip_trailing_slash":
			findings[i].Value = strings.TrimRight(findings[i].Value, "/")
		}
	}
	return findings
}

// stripParamValues normalizes a URL by replacing query parameter values.
// /search?q=foo&page=3 → /search?q=&page=
func stripParamValues(s string) string {
	u, err := url.Parse(s)
	if err != nil {
		return s
	}
	if u.RawQuery == "" {
		return s
	}
	params := u.Query()
	stripped := url.Values{}
	for key := range params {
		stripped.Set(key, "")
	}
	u.RawQuery = stripped.Encode()
	return u.String()
}

// matchGlob does simple glob matching (only supports * wildcards).
// Uses the regex cache to avoid recompilation in hot loops.
func matchGlob(s, pattern string) bool {
	if pattern == "*" {
		return true
	}
	if !strings.Contains(pattern, "*") {
		return s == pattern
	}
	// Convert glob to regex and use cache.
	reStr := "^" + strings.ReplaceAll(regexp.QuoteMeta(pattern), `\*`, `.*`) + "$"
	re, err := cachedCompile(reStr)
	if err != nil {
		return s == pattern
	}
	return re.MatchString(s)
}

// matchesFilter implements a simplified jq-style select filter.
// Supports: select(.field == "value") and select(.field != null)
// Checks == before != to avoid misparsing values containing "!=".
func matchesFilter(obj map[string]interface{}, filter string) bool {
	filter = strings.TrimSpace(filter)

	// Handle piped filters: '.resolved_domains[] | select(...)'
	if idx := strings.Index(filter, "| select("); idx >= 0 {
		filter = filter[idx+2:]
	}

	// Parse select(.field == "value") or select(.field != null)
	if !strings.HasPrefix(filter, "select(") {
		return true // no filter means match all
	}
	inner := strings.TrimPrefix(filter, "select(")
	inner = strings.TrimSuffix(inner, ")")
	inner = strings.TrimSpace(inner)

	// Check == first (before !=) so that "!=" inside a value doesn't confuse the parser.
	if strings.Contains(inner, "==") {
		parts := strings.SplitN(inner, "==", 2)
		field := strings.TrimSpace(parts[0])
		expected := strings.TrimSpace(parts[1])

		val := jsonGetInterface(obj, field)

		if expected == "null" {
			return val == nil
		}
		expected = strings.Trim(expected, `"`)
		if val == nil {
			return false
		}
		return fmt.Sprintf("%v", val) == expected
	}

	if strings.Contains(inner, "!=") {
		parts := strings.SplitN(inner, "!=", 2)
		field := strings.TrimSpace(parts[0])
		expected := strings.TrimSpace(parts[1])

		val := jsonGetInterface(obj, field)

		if expected == "null" {
			return val != nil
		}
		expected = strings.Trim(expected, `"`)
		return fmt.Sprintf("%v", val) != expected
	}

	return true
}

// cmp returns a if non-empty, otherwise b.
func cmp(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
