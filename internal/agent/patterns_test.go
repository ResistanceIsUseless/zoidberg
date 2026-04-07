package agent

import (
	"strings"
	"testing"
)

// ── Curated Pattern Detection Tests ───────────────────────────────────────

func TestPatternScanner_PrivateKeys(t *testing.T) {
	ps := &PatternScanner{categories: buildCuratedCategories()}

	output := []byte(`some config output
-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEA...
-----END RSA PRIVATE KEY-----
more output here`)

	signals := ps.ScanOutput(output, 0)
	found := findSignalByType(signals, "secret")
	if found == nil {
		t.Fatal("expected secret signal for RSA private key, got none")
	}
	if !strings.Contains(found.Context, "private_keys") {
		t.Errorf("expected context to mention private_keys, got %q", found.Context)
	}
	if found.Priority != 1 {
		t.Errorf("expected priority 1, got %d", found.Priority)
	}
}

func TestPatternScanner_JWTTokens(t *testing.T) {
	ps := &PatternScanner{categories: buildCuratedCategories()}

	output := []byte(`Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c`)

	signals := ps.ScanOutput(output, 0)
	found := findSignalByType(signals, "secret")
	if found == nil {
		t.Fatal("expected secret signal for JWT token, got none")
	}
	if !strings.Contains(found.Context, "jwt_tokens") {
		t.Errorf("expected context to mention jwt_tokens, got %q", found.Context)
	}
}

func TestPatternScanner_AWSKeys(t *testing.T) {
	ps := &PatternScanner{categories: buildCuratedCategories()}

	output := []byte(`aws_access_key_id = AKIAIOSFODNN7EXAMPLE
aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY`)

	signals := ps.ScanOutput(output, 0)
	var awsSignal *Signal
	for i, s := range signals {
		if s.SignalType == "secret" && strings.Contains(s.Value, "AKIA") {
			awsSignal = &signals[i]
			break
		}
	}
	if awsSignal == nil {
		t.Fatal("expected secret signal for AWS access key, got none")
	}
}

func TestPatternScanner_GitHubTokens(t *testing.T) {
	ps := &PatternScanner{categories: buildCuratedCategories()}

	output := []byte(`GITHUB_TOKEN=ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij`)

	signals := ps.ScanOutput(output, 0)
	found := findSignalByType(signals, "secret")
	if found == nil {
		t.Fatal("expected secret signal for GitHub token, got none")
	}
	if !strings.Contains(found.Value, "ghp_") {
		t.Errorf("expected value to contain ghp_, got %q", found.Value)
	}
}

func TestPatternScanner_StripeKeys(t *testing.T) {
	ps := &PatternScanner{categories: buildCuratedCategories()}

	// Build key at runtime to avoid GitHub push protection false positive.
	fakeKey := "sk_" + "live_" + "TESTKEY00000000000000000"
	output := []byte(`stripe.api_key = "` + fakeKey + `"`)

	signals := ps.ScanOutput(output, 0)
	var stripeSignal *Signal
	for i, s := range signals {
		if strings.Contains(s.Value, "sk_"+"live_") {
			stripeSignal = &signals[i]
			break
		}
	}
	if stripeSignal == nil {
		t.Fatal("expected secret signal for Stripe key, got none")
	}
}

func TestPatternScanner_GoogleKeys(t *testing.T) {
	ps := &PatternScanner{categories: buildCuratedCategories()}

	output := []byte(`<script>var API_KEY = "AIzaSyD-9tSrke72PouQMnMX-a7eZSW0jkFMBWY";</script>`)

	signals := ps.ScanOutput(output, 0)
	found := findSignalByType(signals, "secret")
	if found == nil {
		t.Fatal("expected secret signal for Google API key, got none")
	}
	if !strings.Contains(found.Value, "AIza") {
		t.Errorf("expected value to contain AIza, got %q", found.Value)
	}
}

func TestPatternScanner_SlackTokens(t *testing.T) {
	ps := &PatternScanner{categories: buildCuratedCategories()}

	// Build token at runtime to avoid GitHub push protection false positive.
	fakeToken := "xoxb" + "-000000000000" + "-TESTTESTTESTTEST"
	output := []byte(`slack_token: ` + fakeToken)

	signals := ps.ScanOutput(output, 0)
	var slackSignal *Signal
	for i, s := range signals {
		if strings.Contains(s.Value, "xoxb"+"-") {
			slackSignal = &signals[i]
			break
		}
	}
	if slackSignal == nil {
		t.Fatal("expected secret signal for Slack token, got none")
	}
}

func TestPatternScanner_AWSInfrastructure(t *testing.T) {
	ps := &PatternScanner{categories: buildCuratedCategories()}

	output := []byte(`Found bucket: mycompany-backups.s3.amazonaws.com
Also found: api.execute-api.us-east-1.amazonaws.com
And RDS: db.cluster-ro-xxx.us-west-2.rds.amazonaws.com`)

	signals := ps.ScanOutput(output, 0)
	infraSignals := filterSignalsByType(signals, "infrastructure")
	if len(infraSignals) == 0 {
		t.Fatal("expected infrastructure signals for AWS endpoints, got none")
	}
	// Should detect at least the S3 bucket
	foundS3 := false
	for _, s := range infraSignals {
		if strings.Contains(s.Value, "s3.amazonaws.com") {
			foundS3 = true
			break
		}
	}
	if !foundS3 {
		t.Error("expected S3 bucket detection in infrastructure signals")
	}
}

func TestPatternScanner_ErrorMessages(t *testing.T) {
	ps := &PatternScanner{categories: buildCuratedCategories()}

	output := []byte(`HTTP/1.1 500 Internal Server Error
Content-Type: text/html

<h1>Error</h1>
<p>SQLSTATE[42S22]: Column not found: 1054 Unknown column 'user.passwrd'</p>
<pre>Traceback (most recent call last):
  File "/app/views.py", line 42, in handler
    result = db.execute(query)
</pre>`)

	signals := ps.ScanOutput(output, 0)
	found := findSignalByType(signals, "info_disclosure")
	if found == nil {
		t.Fatal("expected info_disclosure signal for SQL error, got none")
	}
}

func TestPatternScanner_SerializationMarkers(t *testing.T) {
	ps := &PatternScanner{categories: buildCuratedCategories()}

	output := []byte(`Content-Type: application/x-java-serialized-object
Body: rO0ABXNyABNqYXZhLnV0aWwuQXJyYXlMaXN0`)

	signals := ps.ScanOutput(output, 0)
	found := findSignalByType(signals, "vulnerability")
	if found == nil {
		t.Fatal("expected vulnerability signal for serialization markers, got none")
	}
}

func TestPatternScanner_FirebaseConfig(t *testing.T) {
	ps := &PatternScanner{categories: buildCuratedCategories()}

	output := []byte(`var config = {
  apiKey: "AIzaSyD...",
  authDomain: "myapp.firebaseapp.com",
  databaseURL: "https://myapp-default-rtdb.firebaseio.com",
};`)

	signals := ps.ScanOutput(output, 0)
	found := findSignalByType(signals, "config_leak")
	if found == nil {
		t.Fatal("expected config_leak signal for Firebase config, got none")
	}
}

func TestPatternScanner_JDBCStrings(t *testing.T) {
	ps := &PatternScanner{categories: buildCuratedCategories()}

	output := []byte(`spring.datasource.url=jdbc:mysql://db.internal:3306/appdb?user=root&password=s3cret`)

	signals := ps.ScanOutput(output, 0)
	found := findSignalByType(signals, "secret")
	if found == nil {
		t.Fatal("expected secret signal for JDBC connection string, got none")
	}
	if !strings.Contains(found.Value, "jdbc:") {
		t.Errorf("expected JDBC string in value, got %q", found.Value)
	}
}

func TestPatternScanner_URLCredentials(t *testing.T) {
	ps := &PatternScanner{categories: buildCuratedCategories()}

	output := []byte(`mongodb://admin:password123@mongo.internal:27017/production "`)

	signals := ps.ScanOutput(output, 0)
	found := findSignalByType(signals, "secret")
	if found == nil {
		t.Fatal("expected secret signal for URL with credentials, got none")
	}
}

func TestPatternScanner_WebhookURLs(t *testing.T) {
	ps := &PatternScanner{categories: buildCuratedCategories()}

	output := []byte(`webhook: https://discordapp.com/api/webhooks/123456789/abcdefghijklmnop-QRSTUV`)

	signals := ps.ScanOutput(output, 0)
	var webhookSignal *Signal
	for i, s := range signals {
		if strings.Contains(s.Value, "discordapp.com/api/webhooks") {
			webhookSignal = &signals[i]
			break
		}
	}
	if webhookSignal == nil {
		t.Fatal("expected secret signal for Discord webhook URL, got none")
	}
}

// ── Behavioral Tests ──────────────────────────────────────────────────────

func TestPatternScanner_EmptyOutput(t *testing.T) {
	ps := &PatternScanner{categories: buildCuratedCategories()}

	signals := ps.ScanOutput(nil, 0)
	if len(signals) != 0 {
		t.Errorf("expected 0 signals for nil output, got %d", len(signals))
	}

	signals = ps.ScanOutput([]byte{}, 0)
	if len(signals) != 0 {
		t.Errorf("expected 0 signals for empty output, got %d", len(signals))
	}
}

func TestPatternScanner_MaxBytesLimiting(t *testing.T) {
	ps := &PatternScanner{categories: buildCuratedCategories()}

	// Put a secret past the byte limit — should not be detected.
	padding := strings.Repeat("x", 1000)
	secret := "-----BEGIN RSA PRIVATE KEY-----"
	output := []byte(padding + secret)

	// With limit smaller than the secret's position, it should not be found.
	signals := ps.ScanOutput(output, 500)
	if len(signals) > 0 {
		t.Errorf("expected 0 signals with byte limit before secret, got %d", len(signals))
	}

	// With no limit (0), it should be found.
	signals = ps.ScanOutput(output, 0)
	found := findSignalByType(signals, "secret")
	if found == nil {
		t.Error("expected secret signal with no byte limit")
	}
}

func TestPatternScanner_MaxMatchesPerCategory(t *testing.T) {
	ps := &PatternScanner{categories: buildCuratedCategories()}

	// Create output with many different AWS keys — should cap at maxMatchesPerCat (5).
	var sb strings.Builder
	for i := 0; i < 20; i++ {
		sb.WriteString("AKIAIOSFODNN7EXAM")
		sb.WriteByte(byte('A' + i%26))
		sb.WriteByte(byte('A' + (i+1)%26))
		sb.WriteByte('\n')
	}

	signals := ps.ScanOutput([]byte(sb.String()), 0)
	// Count AWS-specific signals (from aws_keys category).
	awsCount := 0
	for _, s := range signals {
		if strings.Contains(s.Context, "aws_keys") {
			awsCount++
		}
	}
	if awsCount > 5 {
		t.Errorf("expected at most 5 matches per category, got %d AWS key signals", awsCount)
	}
}

func TestPatternScanner_DedupWithinCategory(t *testing.T) {
	ps := &PatternScanner{categories: buildCuratedCategories()}

	// Same key repeated 10 times — should be deduped to 1.
	key := "AKIAIOSFODNN7EXAMPLE\n"
	output := []byte(strings.Repeat(key, 10))

	signals := ps.ScanOutput(output, 0)
	awsCount := 0
	for _, s := range signals {
		if strings.Contains(s.Context, "aws_keys") {
			awsCount++
		}
	}
	if awsCount != 1 {
		t.Errorf("expected 1 deduped AWS key signal, got %d", awsCount)
	}
}

func TestPatternScanner_NoFalsePositivesOnCleanOutput(t *testing.T) {
	ps := &PatternScanner{categories: buildCuratedCategories()}

	// Normal tool output with no secrets or errors.
	output := []byte(`Starting Nmap 7.94 ( https://nmap.org )
Nmap scan report for 192.168.1.1
Host is up (0.0012s latency).
PORT     STATE SERVICE
22/tcp   open  ssh
80/tcp   open  http
443/tcp  open  https
Nmap done: 1 IP address (1 host up) scanned in 1.23 seconds`)

	signals := ps.ScanOutput(output, 0)
	// Should have zero secret/vulnerability signals (maybe a tech fingerprint at most).
	criticals := 0
	for _, s := range signals {
		if s.Priority <= 2 && s.SignalType == "secret" {
			criticals++
		}
	}
	if criticals > 0 {
		t.Errorf("expected 0 critical secret signals for clean nmap output, got %d", criticals)
		for _, s := range signals {
			if s.Priority <= 2 {
				t.Logf("  false positive: type=%s value=%q", s.SignalType, s.Value)
			}
		}
	}
}

// ── Classification Helper Tests ───────────────────────────────────────────

func TestIsVendorAPIKeyPattern(t *testing.T) {
	tests := []struct {
		pattern string
		want    bool
	}{
		{`(?:algolia).{0,40}\b([a-zA-Z0-9]{32})\b`, true},
		{`(?:datadog).{0,40}\b([a-zA-Z-0-9]{40})\b`, true},
		{`(?:shopify) shpat_[a-fA-F0-9]{32}`, false}, // no .{0, after )
		{`AKIA[0-9A-Z]{16}`, false},
		{`access[_-]?key(=| =|:| :)`, false},
	}
	for _, tt := range tests {
		got := isVendorAPIKeyPattern(tt.pattern)
		if got != tt.want {
			t.Errorf("isVendorAPIKeyPattern(%q) = %v, want %v", tt.pattern, got, tt.want)
		}
	}
}

func TestIsCredEnvVarPattern(t *testing.T) {
	tests := []struct {
		pattern string
		want    bool
	}{
		{`access[_-]?key[_-]?secret(=| =|:| :)`, true},
		{`aws[_-]?secret[_-]?access[_-]?key(=| =|:| :)`, true},
		{`(?:algolia).{0,40}\b([a-zA-Z0-9]{32})\b`, false},
		{`AKIA[0-9A-Z]{16}`, false},
	}
	for _, tt := range tests {
		got := isCredEnvVarPattern(tt.pattern)
		if got != tt.want {
			t.Errorf("isCredEnvVarPattern(%q) = %v, want %v", tt.pattern, got, tt.want)
		}
	}
}

func TestIsNamedCredentialPattern(t *testing.T) {
	tests := []struct {
		pattern string
		want    bool
	}{
		{"algolia_api_key", true},
		{"sendgrid_api_key", true},
		{"github_ssh_key", true},
		{"stripe_key_live", true},
		{"test", false},             // too short
		{"django", false},           // no cred keyword
		{`AKIA[0-9A-Z]{16}`, false}, // has regex metacharacters
	}
	for _, tt := range tests {
		got := isNamedCredentialPattern(tt.pattern)
		if got != tt.want {
			t.Errorf("isNamedCredentialPattern(%q) = %v, want %v", tt.pattern, got, tt.want)
		}
	}
}

func TestIsTooGeneric(t *testing.T) {
	tests := []struct {
		pattern string
		want    bool
	}{
		{`\b([a-zA-Z0-9]{30})\b`, true},
		{`\b([a-zA-Z0-9]{40})\b`, true},
		{`django`, true},
		{`(&|[?])redirect=`, true},
		{`<meta[^>]+property="og:title"`, true},
		{`AKIA[0-9A-Z]{16}`, false},
		{`-----BEGIN RSA PRIVATE KEY-----`, false},
	}
	for _, tt := range tests {
		got := isTooGeneric(tt.pattern)
		if got != tt.want {
			t.Errorf("isTooGeneric(%q) = %v, want %v", tt.pattern, got, tt.want)
		}
	}
}

func TestIsCoveredByCurated(t *testing.T) {
	// Build vendor prefixes at runtime to avoid GitHub push protection false positives.
	stripeKey := "sk_" + "live_TESTKEY00000000000000000"
	slackTok := "xoxb" + "-123"

	tests := []struct {
		pattern string
		want    bool
	}{
		{"-----BEGIN RSA PRIVATE KEY-----", true},
		{"AKIAIOSFODNN7EXAMPLE", true},
		{"eyJhbGciOiJIUzI1NiJ9", true},
		{"ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefgh", true},
		{stripeKey, true},
		{"AIzaSyD-abc123", true},
		{slackTok, true},
		{"https://hooks.slack.com/services/T123", true},
		{`(?:algolia).{0,40}\b([a-zA-Z0-9]{32})\b`, false},
		{`access[_-]?key(=| =|:| :)`, false},
	}
	for _, tt := range tests {
		got := isCoveredByCurated(tt.pattern)
		if got != tt.want {
			t.Errorf("isCoveredByCurated(%q) = %v, want %v", tt.pattern, got, tt.want)
		}
	}
}

// ── Singleton Tests ───────────────────────────────────────────────────────

func TestGetPatternScanner_ReturnsNonNil(t *testing.T) {
	// Use a non-existent tools dir — should still return scanner with curated patterns.
	ps := GetPatternScanner("/nonexistent/path")
	if ps == nil {
		t.Fatal("GetPatternScanner should never return nil")
	}
	if len(ps.categories) == 0 {
		t.Error("expected at least curated categories even without regex.txt")
	}
}

func TestPatternScanner_MultipleSecretTypes(t *testing.T) {
	ps := &PatternScanner{categories: buildCuratedCategories()}

	// Build vendor keys at runtime to avoid GitHub push protection false positives.
	stripeKey := "sk_" + "live_TESTKEY00000000000000000"
	output := []byte(`CONFIG:
aws_key=AKIAIOSFODNN7EXAMPLE
github_token=ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij
stripe=` + stripeKey + `
jwt=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U
`)

	signals := ps.ScanOutput(output, 0)
	secretSignals := filterSignalsByType(signals, "secret")
	if len(secretSignals) < 4 {
		t.Errorf("expected at least 4 secret signals (AWS, GitHub, Stripe, JWT), got %d", len(secretSignals))
		for _, s := range secretSignals {
			t.Logf("  signal: %s = %q", s.Context, s.Value)
		}
	}
}

// ── Test Helpers ──────────────────────────────────────────────────────────

func findSignalByType(signals []Signal, signalType string) *Signal {
	for i, s := range signals {
		if s.SignalType == signalType {
			return &signals[i]
		}
	}
	return nil
}

func filterSignalsByType(signals []Signal, signalType string) []Signal {
	var result []Signal
	for _, s := range signals {
		if s.SignalType == signalType {
			result = append(result, s)
		}
	}
	return result
}
