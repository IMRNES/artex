package agent

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/repeater"
	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

// repeaterRunner returns a canned sandbox exec result and records the request.
type repeaterRunner struct {
	last sandbox.ExecRequest
	resp sandbox.ExecResponse
	err  error
}

func (r *repeaterRunner) Exec(_ context.Context, _ string, req sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	r.last = req
	return r.resp, r.err
}

func (r *repeaterRunner) CancelExec(context.Context, string, string) error { return nil }

func TestSandboxRepeaterSendParsesResult(t *testing.T) {
	const want = `{"scheme":"https","host":"example.com","port":443,"hops":[{"request_sent":"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n","status_line":"HTTP/1.1 200 OK","headers":"Server: x","body":"hi","elapsed_ms":12}],"final":{"request_sent":"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n","status_line":"HTTP/1.1 200 OK","headers":"Server: x","body":"hi","elapsed_ms":12},"total_ms":12}`
	runner := &repeaterRunner{resp: sandbox.ExecResponse{Stdout: want + "\n"}}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner})
	t.Cleanup(func() { SetSandboxExecutor(nil) })
	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{TaskID: "7", ScopeDomains: []string{"example.com"}})

	res, err := sandboxRepeaterSend(ctx, "GET / HTTP/1.1\nHost: example.com\n\n", repeater.DefaultOptions())
	if err != nil {
		t.Fatalf("sandboxRepeaterSend: %v", err)
	}
	if res.Scheme != "https" || res.Final.StatusLine != "HTTP/1.1 200 OK" || res.Final.Body != "hi" {
		t.Fatalf("parsed result = %+v", res)
	}
	if len(runner.last.Argv) < 7 || runner.last.Argv[0] != "python3" || runner.last.Argv[1] != "-c" {
		t.Fatalf("exec argv = %v", runner.last.Argv)
	}
	if len(runner.last.ScopeDomains) != 1 || runner.last.ScopeDomains[0] != "example.com" {
		t.Fatalf("exec scope = %v, want the task scope", runner.last.ScopeDomains)
	}
}

func TestSandboxRepeaterSendSurfacesError(t *testing.T) {
	runner := &repeaterRunner{resp: sandbox.ExecResponse{Stdout: `{"error":"the request has no Host header"}` + "\n"}}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner})
	t.Cleanup(func() { SetSandboxExecutor(nil) })
	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{TaskID: "7", ScopeDomains: []string{"example.com"}})

	if _, err := sandboxRepeaterSend(ctx, "GET / HTTP/1.1\n\n", repeater.DefaultOptions()); err == nil || !strings.Contains(err.Error(), "no Host header") {
		t.Fatalf("err = %v, want the sandbox error", err)
	}
}

func TestSandboxRepeaterSendFailsClosedWithoutContext(t *testing.T) {
	runner := &repeaterRunner{}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner})
	t.Cleanup(func() { SetSandboxExecutor(nil) })

	_, err := sandboxRepeaterSend(context.Background(), "GET / HTTP/1.1\nHost: example.com\n\n", repeater.DefaultOptions())
	if !errors.Is(err, sandbox.ErrMissingSandboxContext) {
		t.Fatalf("err = %v, want ErrMissingSandboxContext", err)
	}
}

// repeater_send in sandbox mode runs inside the task sandbox instead of being
// refused on the panel.
func TestRepeaterSendRunsInSandbox(t *testing.T) {
	runner := &repeaterRunner{resp: sandbox.ExecResponse{Stdout: `{"scheme":"http","host":"example.com","port":80,"hops":[{"status_line":"HTTP/1.1 200 OK","headers":"","body":"ok","elapsed_ms":5}],"final":{"status_line":"HTTP/1.1 200 OK","headers":"","body":"ok","elapsed_ms":5},"total_ms":5}` + "\n"}}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner})
	t.Cleanup(func() { SetSandboxExecutor(nil) })
	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{TaskID: "7", ScopeDomains: []string{"example.com"}})

	ts := NewToolSet(nil, "")
	res, err := ts.repeaterSend().Call(ctx, json.RawMessage(`{"raw":"GET / HTTP/1.1\nHost: example.com\n\n"}`), &actool.ToolContext{})
	if err != nil || res.IsError {
		t.Fatalf("repeater_send failed in sandbox mode: err=%v res=%s", err, res.Flatten())
	}
	if !strings.Contains(res.Flatten(), "HTTP/1.1 200 OK") {
		t.Fatalf("unexpected output: %s", res.Flatten())
	}
	if len(runner.last.Argv) < 7 || runner.last.Argv[0] != "python3" {
		t.Fatalf("repeater_send did not execute in the sandbox: argv=%v", runner.last.Argv)
	}
}
