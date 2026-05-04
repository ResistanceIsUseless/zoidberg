package fleet

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"time"

	"github.com/ResistanceIsUseless/zoidberg/pkg/proto"
)

// LocalWorker executes tools as local subprocesses.
type LocalWorker struct{}

func (w *LocalWorker) Name() string { return "local" }

func (w *LocalWorker) Run(ctx context.Context, tool string, args []string, target string) (*proto.Result, error) {
	start := time.Now()

	// Build command: tool binary with args. Target is prepended if not empty.
	cmdArgs := make([]string, 0, len(args)+2)
	if target != "" {
		cmdArgs = append(cmdArgs, "-target", target)
	}
	cmdArgs = append(cmdArgs, args...)

	cmd := exec.CommandContext(ctx, tool, cmdArgs...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()

	exitCode := 0
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			exitCode = exitErr.ExitCode()
		} else {
			return nil, fmt.Errorf("exec %s: %w", tool, err)
		}
	}

	return &proto.Result{
		JobID:    proto.NewJobID(),
		ExitCode: exitCode,
		BytesOut: int64(stdout.Len()),
		Duration: time.Since(start),
		Worker:   "local",
	}, nil
}

// Health always succeeds for local execution.
func (w *LocalWorker) Health(_ context.Context) error { return nil }
