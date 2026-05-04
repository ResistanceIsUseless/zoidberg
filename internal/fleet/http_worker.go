package fleet

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/ResistanceIsUseless/zoidberg/pkg/proto"
)

// HTTPWorker dispatches jobs to a remote fieldkit-mcp worker over HTTP.
// It constructs HMAC-signed job payloads matching fieldkit-mcp's wire format.
type HTTPWorker struct {
	URL    string
	Secret []byte
	Client *http.Client
	pool   string
}

func (w *HTTPWorker) Name() string {
	if w.pool != "" {
		return w.pool
	}
	return w.URL
}

// wireJob is the JSON wire format expected by fieldkit-mcp workers.
type wireJob struct {
	ID        string   `json:"id"`
	Tool      string   `json:"tool"`
	Binary    string   `json:"binary"`
	Target    string   `json:"target"`
	Args      []string `json:"args"`
	Timeout   int      `json:"timeout_s"`
	MaxBytes  int      `json:"max_bytes"`
	IssuedAt  string   `json:"issued_at"`
	Nonce     string   `json:"nonce"`
	Signature string   `json:"signature,omitempty"`
}

// wireResult is the JSON response from fieldkit-mcp workers.
type wireResult struct {
	JobID      string `json:"job_id"`
	Stdout     []byte `json:"stdout"`
	Stderr     []byte `json:"stderr,omitempty"`
	Truncated  bool   `json:"truncated"`
	CacheID    string `json:"cache_id,omitempty"`
	ExitCode   int    `json:"exit_code"`
	DurationMS int64  `json:"duration_ms"`
	Worker     string `json:"worker"`
	Err        string `json:"err,omitempty"`
}

// Run dispatches a tool execution to the remote worker.
func (w *HTTPWorker) Run(ctx context.Context, tool string, args []string, target string) (*proto.Result, error) {
	nonce := randomHex(16)
	now := time.Now().UTC()

	job := wireJob{
		ID:       fmt.Sprintf("%d-%s", now.UnixNano(), randomHex(8)),
		Tool:     tool,
		Binary:   tool,
		Target:   target,
		Args:     args,
		Timeout:  120,
		MaxBytes: 50_000,
		IssuedAt: now.Format(time.RFC3339Nano),
		Nonce:    nonce,
	}

	// Sign using HMAC-SHA256 over canonical fields.
	if len(w.Secret) > 0 {
		sig, err := signJob(job, w.Secret)
		if err != nil {
			return nil, fmt.Errorf("sign job: %w", err)
		}
		job.Signature = sig
	}

	body, err := json.Marshal(job)
	if err != nil {
		return nil, fmt.Errorf("marshal job: %w", err)
	}

	client := w.Client
	if client == nil {
		client = &http.Client{Timeout: 120 * time.Second}
	}

	url := strings.TrimRight(w.URL, "/") + "/job"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("worker request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("worker returned HTTP %d", resp.StatusCode)
	}

	var wr wireResult
	if err := json.NewDecoder(resp.Body).Decode(&wr); err != nil {
		return nil, fmt.Errorf("decode result: %w", err)
	}

	return &proto.Result{
		JobID:    wr.JobID,
		ExitCode: wr.ExitCode,
		BytesOut: int64(len(wr.Stdout)),
		Duration: time.Duration(wr.DurationMS) * time.Millisecond,
		Worker:   wr.Worker,
		Err:      wr.Err,
	}, nil
}

// Health pings the worker's health endpoint.
func (w *HTTPWorker) Health(ctx context.Context) error {
	client := w.Client
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}

	url := strings.TrimRight(w.URL, "/") + "/health"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("health check returned HTTP %d", resp.StatusCode)
	}
	return nil
}

// signJob computes HMAC-SHA256 over canonical job fields, matching
// fieldkit-mcp's proto.Sign implementation.
func signJob(j wireJob, secret []byte) (string, error) {
	type canonical struct {
		ID       string   `json:"id"`
		Tool     string   `json:"tool"`
		Binary   string   `json:"binary"`
		Target   string   `json:"target"`
		Args     []string `json:"args"`
		Timeout  int      `json:"timeout_s"`
		MaxBytes int      `json:"max_bytes"`
		EnvHash  string   `json:"env_hash"`
		IssuedAt string   `json:"issued_at"`
		Nonce    string   `json:"nonce"`
	}
	p := canonical{
		ID:       j.ID,
		Tool:     j.Tool,
		Binary:   j.Binary,
		Target:   j.Target,
		Args:     j.Args,
		Timeout:  j.Timeout,
		MaxBytes: j.MaxBytes,
		EnvHash:  "", // no env from zoidberg fleet dispatch
		IssuedAt: j.IssuedAt,
		Nonce:    j.Nonce,
	}

	payload, err := json.Marshal(p)
	if err != nil {
		return "", err
	}

	h := hmac.New(sha256.New, secret)
	if _, err := h.Write(payload); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("fallback-%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}
