package tools

import (
	"encoding/json"
	"strings"
	"testing"
)

// --- splitLines ---

func TestSplitLines_JSONL(t *testing.T) {
	raw := []byte(`{"host":"a.com"}
{"host":"b.com"}

{"host":"c.com"}
`)
	lines := splitLines(raw, "jsonl")
	if len(lines) != 3 {
		t.Errorf("got %d lines, want 3 (blank lines skipped)", len(lines))
	}
}

func TestSplitLines_JSON(t *testing.T) {
	raw := []byte(`[{"host":"a.com"},{"host":"b.com"}]`)
	lines := splitLines(raw, "json")
	if len(lines) != 1 {
		t.Errorf("json format should return 1 chunk, got %d", len(lines))
	}
}

func TestSplitLines_EmptyFormat(t *testing.T) {
	raw := []byte(`{"host":"a.com"}
{"host":"b.com"}`)
	lines := splitLines(raw, "")
	if len(lines) != 2 {
		t.Errorf("empty format should default to jsonl, got %d lines", len(lines))
	}
}

// --- navigatePath ---

func TestNavigatePath(t *testing.T) {
	obj := map[string]interface{}{
		"foo": map[string]interface{}{
			"bar": "baz",
		},
		"list": []interface{}{"a", "b", "c"},
	}

	tests := []struct {
		path string
		want interface{}
	}{
		{".foo.bar", "baz"},
		{".foo", obj["foo"]},
		{".", obj},
		{"", obj},
		{".nonexistent", nil},
		{".foo.nonexistent", nil},
	}

	for _, tt := range tests {
		got := navigatePath(obj, tt.path)
		wantStr := jsonStr(tt.want)
		gotStr := jsonStr(got)
		if gotStr != wantStr {
			t.Errorf("navigatePath(%q) = %s, want %s", tt.path, gotStr, wantStr)
		}
	}
}

func TestNavigatePath_ArrayExpansion(t *testing.T) {
	obj := map[string]interface{}{
		"items": []interface{}{
			map[string]interface{}{"name": "a"},
			map[string]interface{}{"name": "b"},
		},
	}

	result := navigatePath(obj, ".items[]")
	arr, ok := result.([]interface{})
	if !ok {
		t.Fatalf("expected array, got %T", result)
	}
	if len(arr) != 2 {
		t.Errorf("expected 2 items, got %d", len(arr))
	}
}

// --- splitPath ---

func TestSplitPath(t *testing.T) {
	tests := []struct {
		input string
		want  []string
	}{
		{"foo.bar.baz", []string{"foo", "bar", "baz"}},
		{"foo.bar[].baz", []string{"foo", "bar[]", "baz"}},
		{"single", []string{"single"}},
		{"", nil},
	}

	for _, tt := range tests {
		got := splitPath(tt.input)
		if len(got) != len(tt.want) {
			t.Errorf("splitPath(%q) = %v, want %v", tt.input, got, tt.want)
			continue
		}
		for i := range got {
			if got[i] != tt.want[i] {
				t.Errorf("splitPath(%q)[%d] = %q, want %q", tt.input, i, got[i], tt.want[i])
			}
		}
	}
}

// --- jsonGet ---

func TestJsonGet(t *testing.T) {
	obj := map[string]interface{}{
		"host":   "example.com",
		"port":   float64(443),
		"nested": map[string]interface{}{"value": "deep"},
	}

	if got := jsonGet(obj, ".host"); got != "example.com" {
		t.Errorf("jsonGet(.host) = %q, want %q", got, "example.com")
	}
	if got := jsonGet(obj, ".port"); got != "443" {
		t.Errorf("jsonGet(.port) = %q, want %q", got, "443")
	}
	if got := jsonGet(obj, ".nested.value"); got != "deep" {
		t.Errorf("jsonGet(.nested.value) = %q, want %q", got, "deep")
	}
	if got := jsonGet(obj, ".missing"); got != "" {
		t.Errorf("jsonGet(.missing) = %q, want empty", got)
	}
}

// --- matchGlob ---

func TestMatchGlob(t *testing.T) {
	tests := []struct {
		s, pattern string
		want       bool
	}{
		{"x-powered-by", "x-powered-by", true},
		{"x-powered-by", "x-*", true},
		{"content-type", "x-*", false},
		{"anything", "*", true},
		{"server", "server", true},
		{"server", "Server", false},
	}

	for _, tt := range tests {
		got := matchGlob(tt.s, tt.pattern)
		if got != tt.want {
			t.Errorf("matchGlob(%q, %q) = %v, want %v", tt.s, tt.pattern, got, tt.want)
		}
	}
}

// --- matchesFilter ---

func TestMatchesFilter_SelectEquals(t *testing.T) {
	obj := map[string]interface{}{
		"type": "summary",
		"host": "example.com",
	}

	if !matchesFilter(obj, `select(.type == "summary")`) {
		t.Error("expected match for type == summary")
	}
	if matchesFilter(obj, `select(.type == "detail")`) {
		t.Error("expected no match for type == detail")
	}
}

func TestMatchesFilter_SelectNotNull(t *testing.T) {
	obj := map[string]interface{}{
		"host": "example.com",
	}

	if !matchesFilter(obj, `select(.host != null)`) {
		t.Error("expected match: host is not null")
	}
	if matchesFilter(obj, `select(.missing != null)`) {
		t.Error("expected no match: missing is null")
	}
}

func TestMatchesFilter_SelectNull(t *testing.T) {
	obj := map[string]interface{}{
		"host": "example.com",
	}

	if matchesFilter(obj, `select(.host == null)`) {
		t.Error("expected no match: host is not null")
	}
	if !matchesFilter(obj, `select(.missing == null)`) {
		t.Error("expected match: missing is null")
	}
}

func TestMatchesFilter_PipedFilter(t *testing.T) {
	obj := map[string]interface{}{
		"type": "a_record",
	}

	if !matchesFilter(obj, `.resolved_domains[] | select(.type == "a_record")`) {
		t.Error("expected match for piped filter")
	}
}

func TestMatchesFilter_NoFilter(t *testing.T) {
	obj := map[string]interface{}{"anything": true}
	if !matchesFilter(obj, "") {
		t.Error("empty filter should match everything")
	}
	if !matchesFilter(obj, "not a select") {
		t.Error("non-select filter should match everything")
	}
}

// --- deduplicate ---

func TestDeduplicate(t *testing.T) {
	findings := []ParsedFinding{
		{EntityType: "domain", Value: "a.com"},
		{EntityType: "domain", Value: "b.com"},
		{EntityType: "domain", Value: "a.com"},
		{EntityType: "ip", Value: "1.2.3.4"},
		{EntityType: "ip", Value: "1.2.3.4"},
	}

	deduped := deduplicate(findings)
	if len(deduped) != 3 {
		t.Errorf("deduplicate: got %d, want 3", len(deduped))
	}
}

func TestDeduplicate_Empty(t *testing.T) {
	deduped := deduplicate(nil)
	if len(deduped) != 0 {
		t.Errorf("deduplicate(nil) = %d, want 0", len(deduped))
	}
}

// --- normalize ---

func TestNormalize_Lowercase(t *testing.T) {
	findings := []ParsedFinding{
		{EntityType: "domain", Value: "Example.COM"},
	}
	result := normalize(findings, "lowercase")
	if result[0].Value != "example.com" {
		t.Errorf("lowercase: got %q", result[0].Value)
	}
}

func TestNormalize_StripTrailingSlash(t *testing.T) {
	findings := []ParsedFinding{
		{EntityType: "endpoint", Value: "https://example.com/path/"},
	}
	result := normalize(findings, "strip_trailing_slash")
	if result[0].Value != "https://example.com/path" {
		t.Errorf("strip_trailing_slash: got %q", result[0].Value)
	}
}

func TestNormalize_StripParamValues(t *testing.T) {
	findings := []ParsedFinding{
		{EntityType: "endpoint", Value: "https://example.com/search?q=foo&page=3"},
	}
	result := normalize(findings, "strip_param_values")
	// After stripping, params should have empty values.
	if strings.Contains(result[0].Value, "foo") {
		t.Errorf("strip_param_values should remove param values, got %q", result[0].Value)
	}
	if !strings.Contains(result[0].Value, "q=") {
		t.Errorf("strip_param_values should preserve param keys, got %q", result[0].Value)
	}
}

// --- cmp ---

func TestCmp(t *testing.T) {
	if got := cmp("a", "b"); got != "a" {
		t.Errorf("cmp(a, b) = %q, want a", got)
	}
	if got := cmp("", "b"); got != "b" {
		t.Errorf("cmp('', b) = %q, want b", got)
	}
}

// --- Extract (integration with full manifest) ---

func TestExtract_EntityMappings(t *testing.T) {
	manifest := &ToolManifest{
		Name: "subscope",
		Parsing: ParsingConfig{
			Format: "jsonl",
			Extractors: map[string]ExtractorConfig{
				"domains": {
					Enabled: true,
					EntityMappings: []EntityMapping{
						{Field: ".domain", EntityType: "domain", Confidence: "high"},
						{Field: ".ip", EntityType: "ip", Confidence: "high"},
					},
				},
			},
		},
	}

	raw := `{"domain":"a.com","ip":"1.1.1.1"}
{"domain":"b.com","ip":"2.2.2.2"}
{"domain":"a.com","ip":"3.3.3.3"}
`
	result := &RunResult{Stdout: []byte(raw)}

	parser := NewParserEngine()
	findings := parser.Extract(manifest, result)

	if len(findings) == 0 {
		t.Fatal("expected findings from entity mappings")
	}

	// Should have domains and IPs.
	domains := 0
	ips := 0
	for _, f := range findings {
		switch f.EntityType {
		case "domain":
			domains++
		case "ip":
			ips++
		}
		if f.SourceTool != "subscope" {
			t.Errorf("SourceTool = %q, want subscope", f.SourceTool)
		}
	}

	// Global dedup: a.com appears twice but should be deduped.
	if domains != 2 {
		t.Errorf("domains = %d, want 2 (a.com deduped)", domains)
	}
	if ips != 3 {
		t.Errorf("ips = %d, want 3", ips)
	}
}

func TestExtract_JSONPath(t *testing.T) {
	manifest := &ToolManifest{
		Name: "subfinder",
		Parsing: ParsingConfig{
			Format: "jsonl",
			Extractors: map[string]ExtractorConfig{
				"hosts": {
					Enabled:    true,
					JSONPath:   ".host",
					EntityType: "domain",
					Confidence: "high",
				},
			},
		},
	}

	raw := `{"host":"sub1.example.com"}
{"host":"sub2.example.com"}
`
	result := &RunResult{Stdout: []byte(raw)}

	parser := NewParserEngine()
	findings := parser.Extract(manifest, result)

	if len(findings) != 2 {
		t.Fatalf("expected 2 findings, got %d", len(findings))
	}
	if findings[0].Value != "sub1.example.com" {
		t.Errorf("first finding = %q", findings[0].Value)
	}
}

func TestExtract_CustomRegex(t *testing.T) {
	manifest := &ToolManifest{
		Name: "katana",
		Parsing: ParsingConfig{
			Format: "jsonl",
			Extractors: map[string]ExtractorConfig{
				"custom": {
					Enabled: true,
					Custom: []CustomExtractor{
						{
							Name:       "api_keys",
							Pattern:    `(?i)api[_-]?key[=:]\s*["']?([a-zA-Z0-9]{20,})`,
							EntityType: "secret",
							Confidence: "high",
						},
					},
				},
			},
		},
	}

	raw := `{"url":"https://example.com/config.js","body":"var apiKey='ABCDEFGHIJKLMNOPQRSTU'"}`
	result := &RunResult{Stdout: []byte(raw)}

	parser := NewParserEngine()
	findings := parser.Extract(manifest, result)

	if len(findings) != 1 {
		t.Fatalf("expected 1 custom regex finding, got %d", len(findings))
	}
	if findings[0].EntityType != "secret" {
		t.Errorf("EntityType = %q, want secret", findings[0].EntityType)
	}
}

func TestExtract_CustomJSONFilter(t *testing.T) {
	manifest := &ToolManifest{
		Name: "test-tool",
		Parsing: ParsingConfig{
			Format: "jsonl",
			Extractors: map[string]ExtractorConfig{
				"custom": {
					Enabled: true,
					Custom: []CustomExtractor{
						{
							Name:       "a_records",
							JSONFilter: `select(.type == "a_record")`,
							EntityType: "dns_record",
							Confidence: "high",
						},
					},
				},
			},
		},
	}

	raw := `{"type":"a_record","domain":"a.com","value":"1.1.1.1"}
{"type":"cname","domain":"b.com","value":"c.com"}
{"type":"a_record","domain":"d.com","value":"2.2.2.2"}
`
	result := &RunResult{Stdout: []byte(raw)}

	parser := NewParserEngine()
	findings := parser.Extract(manifest, result)

	if len(findings) != 2 {
		t.Fatalf("expected 2 json filter findings, got %d", len(findings))
	}
	for _, f := range findings {
		if f.EntityType != "dns_record" {
			t.Errorf("EntityType = %q, want dns_record", f.EntityType)
		}
	}
}

func TestExtract_Headers(t *testing.T) {
	manifest := &ToolManifest{
		Name: "httpx",
		Parsing: ParsingConfig{
			Format: "jsonl",
			Extractors: map[string]ExtractorConfig{
				"headers": {
					Enabled:     true,
					JSONPath:    ".response.headers",
					Interesting: []string{"x-powered-by", "server", "x-*"},
				},
			},
		},
	}

	raw := `{"response":{"headers":{"X-Powered-By":"Express","Content-Type":"text/html","Server":"nginx"}}}`
	result := &RunResult{Stdout: []byte(raw)}

	parser := NewParserEngine()
	findings := parser.Extract(manifest, result)

	if len(findings) < 2 {
		t.Fatalf("expected >= 2 header findings, got %d", len(findings))
	}

	foundPoweredBy := false
	foundServer := false
	for _, f := range findings {
		if f.EntityType != "header_pattern" {
			t.Errorf("EntityType = %q, want header_pattern", f.EntityType)
		}
		if strings.Contains(f.Value, "X-Powered-By") {
			foundPoweredBy = true
		}
		if strings.Contains(f.Value, "Server") || strings.Contains(f.Value, "server") {
			foundServer = true
		}
	}
	if !foundPoweredBy {
		t.Error("expected X-Powered-By header finding")
	}
	if !foundServer {
		t.Error("expected Server header finding")
	}
}

func TestExtract_JSURLs(t *testing.T) {
	manifest := &ToolManifest{
		Name: "webscope",
		Parsing: ParsingConfig{
			Format: "jsonl",
			Extractors: map[string]ExtractorConfig{
				"js": {
					Enabled:       true,
					ExtractJSURLs: true,
				},
			},
		},
	}

	raw := `{"response":{"body":"<html><script src=\"/js/app.js\"></script><script src=\"/js/vendor.js?v=2\"></script></html>"}}`
	result := &RunResult{Stdout: []byte(raw)}

	parser := NewParserEngine()
	findings := parser.Extract(manifest, result)

	if len(findings) != 2 {
		t.Fatalf("expected 2 JS URL findings, got %d", len(findings))
	}
	for _, f := range findings {
		if f.EntityType != "javascript_source" {
			t.Errorf("EntityType = %q, want javascript_source", f.EntityType)
		}
	}
}

func TestExtract_InlinePatterns(t *testing.T) {
	manifest := &ToolManifest{
		Name: "katana",
		Parsing: ParsingConfig{
			Format: "jsonl",
			Extractors: map[string]ExtractorConfig{
				"patterns": {
					Enabled:        true,
					InlinePatterns: []string{`todo|fixme|hack`},
				},
			},
		},
	}

	raw := `{"body":"// TODO: fix this\n// HACK: workaround\nsome normal code"}`
	result := &RunResult{Stdout: []byte(raw)}

	parser := NewParserEngine()
	findings := parser.Extract(manifest, result)

	if len(findings) == 0 {
		t.Fatal("expected pattern match findings")
	}
	for _, f := range findings {
		if f.EntityType != "pattern_match" {
			t.Errorf("EntityType = %q, want pattern_match", f.EntityType)
		}
	}
}

func TestExtract_Forms(t *testing.T) {
	manifest := &ToolManifest{
		Name: "webscope",
		Parsing: ParsingConfig{
			Format: "jsonl",
			Extractors: map[string]ExtractorConfig{
				"forms": {
					Enabled:            true,
					HiddenFields:       true,
					ActionsAsEndpoints: true,
					JSONPath:           ".response.body",
				},
			},
		},
	}

	raw := `{"response":{"body":"<form action=\"/login\"><input type=\"hidden\" name=\"csrf_token\" value=\"abc123\"><input type=\"text\" name=\"user\"></form>"}}`
	result := &RunResult{Stdout: []byte(raw)}

	parser := NewParserEngine()
	findings := parser.Extract(manifest, result)

	foundHidden := false
	foundEndpoint := false
	for _, f := range findings {
		if f.EntityType == "hidden_field" && f.Value == "csrf_token" {
			foundHidden = true
		}
		if f.EntityType == "endpoint" && f.Value == "/login" {
			foundEndpoint = true
		}
	}
	if !foundHidden {
		t.Error("expected hidden_field finding for csrf_token")
	}
	if !foundEndpoint {
		t.Error("expected endpoint finding for /login form action")
	}
}

func TestExtract_EmptyStdout(t *testing.T) {
	manifest := &ToolManifest{
		Name: "subfinder",
		Parsing: ParsingConfig{
			Format: "jsonl",
			Extractors: map[string]ExtractorConfig{
				"hosts": {Enabled: true, JSONPath: ".host", EntityType: "domain"},
			},
		},
	}

	result := &RunResult{Stdout: nil}
	parser := NewParserEngine()
	findings := parser.Extract(manifest, result)
	if findings != nil {
		t.Errorf("expected nil findings for empty stdout, got %d", len(findings))
	}
}

func TestExtract_DisabledExtractor(t *testing.T) {
	manifest := &ToolManifest{
		Name: "subfinder",
		Parsing: ParsingConfig{
			Format: "jsonl",
			Extractors: map[string]ExtractorConfig{
				"hosts": {Enabled: false, JSONPath: ".host", EntityType: "domain"},
			},
		},
	}

	raw := `{"host":"example.com"}`
	result := &RunResult{Stdout: []byte(raw)}

	parser := NewParserEngine()
	findings := parser.Extract(manifest, result)
	if len(findings) != 0 {
		t.Errorf("disabled extractor should produce 0 findings, got %d", len(findings))
	}
}

func TestExtract_Metadata(t *testing.T) {
	manifest := &ToolManifest{
		Name: "webscope",
		Parsing: ParsingConfig{
			Format: "jsonl",
			Extractors: map[string]ExtractorConfig{
				"stats": {
					Enabled:  true,
					JSONPath: ".stats",
					StoreAs:  "metadata",
				},
			},
		},
	}

	raw := `{"stats":{"total":42,"found":10}}`
	result := &RunResult{Stdout: []byte(raw)}

	parser := NewParserEngine()
	findings := parser.Extract(manifest, result)

	if len(findings) != 1 {
		t.Fatalf("expected 1 metadata finding, got %d", len(findings))
	}
	if findings[0].StoreAs != "metadata" {
		t.Errorf("StoreAs = %q, want metadata", findings[0].StoreAs)
	}
	if findings[0].EntityType != "metadata" {
		t.Errorf("EntityType = %q, want metadata", findings[0].EntityType)
	}
}

func TestExtract_FilterMetadata(t *testing.T) {
	manifest := &ToolManifest{
		Name: "subscope",
		Parsing: ParsingConfig{
			Format: "jsonl",
			Extractors: map[string]ExtractorConfig{
				"summary": {
					Enabled:    true,
					JSONFilter: `select(.type == "summary")`,
					StoreAs:    "metadata",
				},
			},
		},
	}

	raw := `{"type":"result","domain":"a.com"}
{"type":"summary","total":42,"found":10}
`
	result := &RunResult{Stdout: []byte(raw)}

	parser := NewParserEngine()
	findings := parser.Extract(manifest, result)

	if len(findings) != 1 {
		t.Fatalf("expected 1 filter metadata finding, got %d", len(findings))
	}
	if findings[0].StoreAs != "metadata" {
		t.Errorf("StoreAs = %q, want metadata", findings[0].StoreAs)
	}
}

// --- stripParamValues ---

func TestStripParamValues(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"/search?q=foo&page=3", "/search?page=&q="},
		{"/path", "/path"},
		{"invalid url %%", "invalid url %%"},
	}

	for _, tt := range tests {
		got := stripParamValues(tt.input)
		if got != tt.want {
			t.Errorf("stripParamValues(%q) = %q, want %q", tt.input, got, tt.want)
		}
	}
}

// --- helper ---

func jsonStr(v interface{}) string {
	data, _ := json.Marshal(v)
	return string(data)
}

func TestExtract_HttpxEntityMappingsMetadata(t *testing.T) {
	// Simulates the httpx.yaml web_probes extractor: entity_mappings with
	// metadata-only siblings that should be bundled onto the endpoint finding.
	manifest := &ToolManifest{
		Name: "httpx",
		Parsing: ParsingConfig{
			Format: "jsonl",
			Extractors: map[string]ExtractorConfig{
				"web_probes": {
					Enabled:     true,
					Deduplicate: true,
					EntityMappings: []EntityMapping{
						{Field: ".url", EntityType: "endpoint"},
						{Field: ".status_code", MetadataKey: "status_code"},
						{Field: ".title", MetadataKey: "title"},
						{Field: ".content_type", MetadataKey: "content_type"},
						{Field: ".webserver", MetadataKey: "webserver"},
						{Field: ".content_length", MetadataKey: "content_length"},
						{Field: ".tech", MetadataKey: "tech"},
					},
				},
			},
		},
	}

	raw := `{"url":"https://exchange.campuscloud.io/owa/auth/logon.aspx","status_code":200,"title":"Outlook","content_type":"text/html; charset=utf-8","webserver":"Microsoft-IIS/10.0","content_length":4096,"tech":["ASP.NET","Microsoft IIS"],"a":["203.0.113.45"]}
{"url":"https://mail.campuscloud.io/","status_code":301,"title":"","content_type":"text/html","webserver":"nginx","content_length":162}
`
	result := &RunResult{Stdout: []byte(raw)}

	parser := NewParserEngine()
	findings := parser.Extract(manifest, result)

	if len(findings) != 2 {
		t.Fatalf("expected 2 endpoint findings, got %d", len(findings))
	}

	// First finding: exchange URL with full metadata.
	f := findings[0]
	if f.EntityType != "endpoint" {
		t.Errorf("finding[0] entity_type = %q, want endpoint", f.EntityType)
	}
	if f.Value != "https://exchange.campuscloud.io/owa/auth/logon.aspx" {
		t.Errorf("finding[0] value = %q", f.Value)
	}
	if f.Metadata["status_code"] != "200" {
		t.Errorf("finding[0] metadata status_code = %q, want 200", f.Metadata["status_code"])
	}
	if f.Metadata["title"] != "Outlook" {
		t.Errorf("finding[0] metadata title = %q, want Outlook", f.Metadata["title"])
	}
	if f.Metadata["content_type"] != "text/html; charset=utf-8" {
		t.Errorf("finding[0] metadata content_type = %q", f.Metadata["content_type"])
	}
	if f.Metadata["webserver"] != "Microsoft-IIS/10.0" {
		t.Errorf("finding[0] metadata webserver = %q", f.Metadata["webserver"])
	}
	if f.Metadata["content_length"] != "4096" {
		t.Errorf("finding[0] metadata content_length = %q, want 4096", f.Metadata["content_length"])
	}
	// .tech is an array — jsonGet formats it as a string representation.
	if f.Metadata["tech"] == "" {
		t.Error("finding[0] metadata tech is empty, expected non-empty")
	}

	// Second finding: mail URL with metadata (title is empty, should not appear).
	f2 := findings[1]
	if f2.Metadata["status_code"] != "301" {
		t.Errorf("finding[1] metadata status_code = %q, want 301", f2.Metadata["status_code"])
	}
	if f2.Metadata["webserver"] != "nginx" {
		t.Errorf("finding[1] metadata webserver = %q, want nginx", f2.Metadata["webserver"])
	}
	// title was empty string — jsonGet returns "" which is skipped by extractEntityMappings.
	if _, ok := f2.Metadata["title"]; ok {
		t.Errorf("finding[1] metadata should not have empty title, got %q", f2.Metadata["title"])
	}
}
