package agent

import (
	"context"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
)

// recordingRunner captures the ExecRequest so the test can see which scope the
// executor actually sent to the runner.
type recordingRunner struct {
	mu   sync.Mutex
	reqs []sandbox.ExecRequest
}

func (r *recordingRunner) Exec(_ context.Context, _ string, req sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	r.mu.Lock()
	r.reqs = append(r.reqs, req)
	r.mu.Unlock()
	return sandbox.ExecResponse{ExitCode: 0}, nil
}

func (r *recordingRunner) CancelExec(context.Context, string, string) error { return nil }

func (r *recordingRunner) last(t *testing.T) sandbox.ExecRequest {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.reqs) == 0 {
		t.Fatal("runner received no Exec call")
	}
	return r.reqs[len(r.reqs)-1]
}

// A scope the operator approves mid-run has to reach the very next command. The
// ctx snapshot is taken when the run starts, so relying on it alone keeps the
// worker on the old (empty) scope and it reports the target as unreachable.
func TestExecInSandboxPrefersFreshScope(t *testing.T) {
	runner := &recordingRunner{}
	live := []string{"approved-mid-run.example"}
	SetSandboxExecutor(&SandboxExecutor{
		Mode:   sandbox.ModeRequired,
		Runner: runner,
		ScopeFor: func(string) ([]string, []string) {
			return live, []string{"203.0.113.0/24"}
		},
	})
	t.Cleanup(func() { SetSandboxExecutor(nil) })

	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{
		TaskID:       "scope-refresh",
		ScopeDomains: []string{"stale.example"},
	})
	if _, err := ExecInSandbox(ctx, []string{"true"}, "", 1000, nil); err != nil {
		t.Fatalf("ExecInSandbox: %v", err)
	}

	got := runner.last(t)
	if len(got.ScopeDomains) != 1 || got.ScopeDomains[0] != "approved-mid-run.example" {
		t.Fatalf("scope domains = %v, want the freshly approved host", got.ScopeDomains)
	}
	if len(got.ScopeCIDRs) != 1 || got.ScopeCIDRs[0] != "203.0.113.0/24" {
		t.Fatalf("scope cidrs = %v, want the fresh range", got.ScopeCIDRs)
	}
}

// An empty fresh read must not silently widen anything: with no approved rows the
// snapshot stays in place. It is the deny-by-default proxy that then refuses,
// which is the correct outcome for a task with no scope.
func TestExecInSandboxKeepsSnapshotWhenFreshScopeEmpty(t *testing.T) {
	runner := &recordingRunner{}
	SetSandboxExecutor(&SandboxExecutor{
		Mode:     sandbox.ModeRequired,
		Runner:   runner,
		ScopeFor: func(string) ([]string, []string) { return nil, nil },
	})
	t.Cleanup(func() { SetSandboxExecutor(nil) })

	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{
		TaskID:       "scope-keep",
		ScopeDomains: []string{"snapshot.example"},
	})
	if _, err := ExecInSandbox(ctx, []string{"true"}, "", 1000, nil); err != nil {
		t.Fatalf("ExecInSandbox: %v", err)
	}

	got := runner.last(t)
	if len(got.ScopeDomains) != 1 || got.ScopeDomains[0] != "snapshot.example" {
		t.Fatalf("scope domains = %v, want the ctx snapshot", got.ScopeDomains)
	}
}

// Without ScopeFor the snapshot is all there is; existing callers and tests must
// keep working unchanged.
func TestExecInSandboxWithoutScopeForUsesSnapshot(t *testing.T) {
	runner := &recordingRunner{}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner})
	t.Cleanup(func() { SetSandboxExecutor(nil) })

	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{
		TaskID:       "scope-nil",
		ScopeDomains: []string{"snapshot.example"},
	})
	if _, err := ExecInSandbox(ctx, []string{"true"}, "", 1000, nil); err != nil {
		t.Fatalf("ExecInSandbox: %v", err)
	}

	got := runner.last(t)
	if len(got.ScopeDomains) != 1 || got.ScopeDomains[0] != "snapshot.example" {
		t.Fatalf("scope domains = %v, want the ctx snapshot", got.ScopeDomains)
	}
}
