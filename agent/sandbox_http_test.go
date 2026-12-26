package agent

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/webshell"
)

// httpSandboxRunner simulates the task sandbox for sandboxHTTPRequest: it
// records the request, writes the canned response body to the resp file in the
// task workspace (the runner mirrors TaskDir to /workspace), and prints the
// helper's JSON status line.
type httpSandboxRunner struct {
	dir     string
	last    sandbox.ExecRequest
	reqBody []byte
	status  int
	body    []byte
	headers map[string]string
}

func (r *httpSandboxRunner) Exec(_ context.Context, _ string, req sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	r.last = req
	// argv: python3 -c script METHOD url_b64 hdrs_b64 req_name resp_name timeout limit
	if len(req.Argv) < 9 {
		return sandbox.ExecResponse{ExitCode: 1, Stderr: "bad argv"}, nil
	}
	reqName, respName := req.Argv[6], req.Argv[7]
	taskDir := ""
	if r.dir != "" {
		taskDir = r.dir
	}
	if taskDir != "" && reqName != "" {
		if raw, err := os.ReadFile(filepath.Join(taskDir, reqName)); err == nil {
			r.reqBody = raw
		}
		if err := os.WriteFile(filepath.Join(taskDir, respName), r.body, 0o600); err != nil {
			return sandbox.ExecResponse{ExitCode: 1, Stderr: err.Error()}, nil
		}
	}
	line, _ := json.Marshal(map[string]any{"status": r.status, "headers": r.headers, "bytes": len(r.body)})
	return sandbox.ExecResponse{ExitCode: 0, Stdout: string(line) + "\n"}, nil
}

func (r *httpSandboxRunner) CancelExec(context.Context, string, string) error { return nil }

func TestSandboxHTTPRequestSendsBodyThroughTaskWorkspace(t *testing.T) {
	dir := t.TempDir()
	runner := &httpSandboxRunner{dir: dir, status: 200, body: []byte("hello"), headers: map[string]string{"Server": "x"}}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner})
	t.Cleanup(func() { SetSandboxExecutor(nil) })
	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{TaskID: "7", TaskDir: dir, ScopeDomains: []string{"example.com"}})

	res, err := sandboxHTTPRequest(ctx, "POST", "https://example.com/shell.php", map[string]string{"User-Agent": "ua"}, []byte("echo=id"), 0, 0)
	if err != nil {
		t.Fatalf("sandboxHTTPRequest: %v", err)
	}
	if res.Status != 200 || string(res.Body) != "hello" || res.Headers["Server"] != "x" {
		t.Fatalf("response = %+v", res)
	}
	if runner.last.Argv[0] != "python3" || runner.last.Argv[3] != "POST" {
		t.Fatalf("argv = %v", runner.last.Argv)
	}
	rawURL, _ := base64.StdEncoding.DecodeString(runner.last.Argv[4])
	if string(rawURL) != "https://example.com/shell.php" {
		t.Fatalf("url arg = %q", rawURL)
	}
	if string(runner.reqBody) != "echo=id" {
		t.Fatalf("request body in workspace = %q", runner.reqBody)
	}
	if len(runner.last.ScopeDomains) != 1 || runner.last.ScopeDomains[0] != "example.com" {
		t.Fatalf("scope = %v", runner.last.ScopeDomains)
	}
	// The body and response files must not linger in the task workspace.
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".artex-http-") {
			t.Fatalf("workspace file %s was not cleaned up", e.Name())
		}
	}
}

func TestSandboxHTTPRequestFailsClosedWithoutContext(t *testing.T) {
	runner := &httpSandboxRunner{}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner})
	t.Cleanup(func() { SetSandboxExecutor(nil) })
	_, err := sandboxHTTPRequest(context.Background(), "GET", "https://example.com", nil, nil, 0, 0)
	if err == nil || !strings.Contains(err.Error(), "ARTEX_SANDBOX=required") {
		t.Fatalf("err = %v, want a fail-closed ARTEX_SANDBOX=required error", err)
	}
	if runner.last.Argv != nil {
		t.Fatal("a fail-closed request must not reach the runner")
	}
}

// webshell_exec in sandbox mode sends its request from inside the task sandbox
// (SandboxSender) instead of from the panel host.
func TestWebshellExecUsesSandboxSender(t *testing.T) {
	dir := t.TempDir()
	runner := &httpSandboxRunner{dir: dir, status: 200, body: []byte("ok"), headers: map[string]string{"Content-Type": "text/plain"}}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner})
	t.Cleanup(func() { SetSandboxExecutor(nil) })
	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{TaskID: "7", TaskDir: dir, ScopeDomains: []string{"example.com"}})

	ts := NewToolSet(nil, "")
	cli := ts.wsClientFrom(ctx, wsConn{URL: "https://example.com/s.php", Password: "p", Encoder: "raw", ScriptType: "php"})
	if cli.SandboxSender == nil || cli.Ctx == nil {
		t.Fatal("wsClientFrom did not attach the sandbox transport in ARTEX_SANDBOX=required mode")
	}
	if _, err := cli.Test(); err != nil {
		t.Fatalf("webshell Test through the sandbox transport: %v", err)
	}
	if runner.last.Argv == nil || runner.last.Argv[0] != "python3" || runner.last.Argv[3] != "POST" {
		t.Fatalf("webshell request did not run inside the sandbox: argv=%v", runner.last.Argv)
	}
	if !strings.Contains(string(runner.reqBody), "p") {
		t.Fatalf("request body in workspace = %q, want the encrypted webshell payload", runner.reqBody)
	}
}

// webshell.Client with SandboxSender set never dials the target itself.
func TestWebshellClientSandboxSenderIsUsed(t *testing.T) {
	dir := t.TempDir()
	runner := &httpSandboxRunner{dir: dir, status: 200, body: []byte("ok")}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner})
	t.Cleanup(func() { SetSandboxExecutor(nil) })
	cli := &webshell.Client{
		URL: "https://example.com/s.php", Password: "p", Encoder: "raw", ScriptType: "php",
		Timeout: 2e9,
	}
	cli.Ctx = WithSandboxRunInfo(context.Background(), SandboxRunInfo{TaskID: "7", TaskDir: dir})
	cli.SandboxSender = WebshellSandboxSender()
	if _, err := cli.ExecCmd("id"); err != nil {
		t.Fatalf("ExecCmd via SandboxSender: %v", err)
	}
	if runner.last.Argv == nil {
		t.Fatal("the sandbox runner saw no request")
	}
}
