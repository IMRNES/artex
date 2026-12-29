package agent

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/survey"
	actool "github.com/Autumn-27/norma/tool"
)

type localPythonRunner struct {
	dir  string
	last sandbox.ExecRequest
}

func (r *localPythonRunner) Exec(ctx context.Context, _ string, req sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	r.last = req
	if len(req.Argv) == 0 {
		return sandbox.ExecResponse{ExitCode: 1, Stderr: "empty argv"}, nil
	}
	cmd := exec.CommandContext(ctx, req.Argv[0], req.Argv[1:]...)
	cmd.Dir = r.dir
	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	code := 0
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else {
			return sandbox.ExecResponse{ExitCode: 1, Stderr: err.Error()}, nil
		}
	}
	return sandbox.ExecResponse{
		ExitCode: code,
		Stdout:   stdout.String(),
		Stderr:   stderr.String(),
	}, nil
}

func (r *localPythonRunner) CancelExec(context.Context, string, string) error { return nil }

type captureExecRunner struct {
	last sandbox.ExecRequest
	resp sandbox.ExecResponse
}

func (r *captureExecRunner) Exec(_ context.Context, _ string, req sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	r.last = req
	return r.resp, nil
}

func (r *captureExecRunner) CancelExec(context.Context, string, string) error { return nil }

func TestPortScanSandboxFailClosedWithoutContext(t *testing.T) {
	requireSandboxForTest(t)
	ts := NewToolSet(nil, "")
	res, err := ts.portScanTool().Call(context.Background(), json.RawMessage(`{"targets":"127.0.0.1"}`), nil)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "ARTEX_SANDBOX=required") {
		t.Fatalf("expected fail-closed ARTEX_SANDBOX=required error, got err=%v res=%s", err, res.Flatten())
	}
}

func TestPortScanSandboxExecutesInSandbox(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not installed")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			_ = c.Close()
		}
	}()
	openPort := ln.Addr().(*net.TCPAddr).Port

	dir := t.TempDir()
	runner := &localPythonRunner{dir: dir}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner})
	t.Cleanup(func() { SetSandboxExecutor(nil) })

	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{
		TaskID:  "42",
		TaskDir: dir,
	})
	ts := NewToolSet(nil, "")
	in, _ := json.Marshal(map[string]any{
		"targets":  "127.0.0.1",
		"ports":    strconv.Itoa(openPort),
		"wait_sec": 15,
	})
	res, err := ts.portScanTool().Call(ctx, in, nil)
	if err != nil || res.IsError {
		t.Fatalf("port_scan failed: err=%v res=%s", err, res.Flatten())
	}
	out := res.Flatten()
	if !strings.Contains(out, "port scan complete") || !strings.Contains(out, strconv.Itoa(openPort)) {
		t.Fatalf("unexpected port_scan output: %s", out)
	}
	if len(runner.last.Argv) == 0 || runner.last.Argv[0] != "python3" {
		t.Fatalf("expected python3 exec in sandbox, got argv=%v", runner.last.Argv)
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".artex-portscan-") {
			t.Fatalf("temp config %s was not cleaned up", e.Name())
		}
	}
}

func TestDirScanSandboxFailClosedWithoutContext(t *testing.T) {
	requireSandboxForTest(t)
	ts := NewToolSet(nil, "")
	res, err := ts.dirScanTool().Call(context.Background(), json.RawMessage(`{"base_url":"https://example.com"}`), nil)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "ARTEX_SANDBOX=required") {
		t.Fatalf("expected fail-closed ARTEX_SANDBOX=required error, got err=%v res=%s", err, res.Flatten())
	}
}

func TestDirScanSandboxExecutesInSandbox(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not installed")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("hello"))
		case "/redir":
			http.Redirect(w, r, "/login", http.StatusFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	runner := &localPythonRunner{dir: dir}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner})
	t.Cleanup(func() { SetSandboxExecutor(nil) })

	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{
		TaskID:  "42",
		TaskDir: dir,
	})
	ts := NewToolSet(nil, "")
	in, _ := json.Marshal(map[string]any{
		"base_url": srv.URL,
		"wordlist": "ok\nredir\nmissing",
		"wait_sec": 15,
	})
	res, err := ts.dirScanTool().Call(ctx, in, nil)
	if err != nil || res.IsError {
		t.Fatalf("dir_scan failed: err=%v res=%s", err, res.Flatten())
	}
	out := res.Flatten()
	if !strings.Contains(out, "[200] /ok") || !strings.Contains(out, "[302] /redir") || strings.Contains(out, "/missing") {
		t.Fatalf("unexpected dir_scan output: %s", out)
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".artex-dirscan-") {
			t.Fatalf("temp config %s was not cleaned up", e.Name())
		}
	}
}

func TestWebScreenshotAndAnnotateSandboxDispatch(t *testing.T) {
	dir := t.TempDir()
	shotPath := filepath.Join(dir, "shot.png")
	if err := os.WriteFile(shotPath, make([]byte, 1200), 0o600); err != nil {
		t.Fatal(err)
	}
	annotatedPath := filepath.Join(dir, "shot-annotated.png")
	if err := os.WriteFile(annotatedPath, make([]byte, 1200), 0o600); err != nil {
		t.Fatal(err)
	}

	runner := &captureExecRunner{resp: sandbox.ExecResponse{ExitCode: 0}}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner})
	t.Cleanup(func() { SetSandboxExecutor(nil) })

	ts := NewToolSet(nil, "")
	ts.SetDroidDir(dir)
	tc := &actool.ToolContext{WorkingDir: dir}

	// Without sandbox context: fail closed.
	res, _ := ts.screenshotTool().Call(context.Background(), json.RawMessage(`{"url":"https://example.com"}`), tc)
	if !res.IsError || !strings.Contains(res.Flatten(), "ARTEX_SANDBOX=required") {
		t.Fatalf("web_screenshot without context should fail closed, got %s", res.Flatten())
	}
	res, _ = ts.annotateTool().Call(context.Background(), json.RawMessage(`{"img":"shot.png","x":10,"y":10,"label":"tap"}`), tc)
	if !res.IsError || !strings.Contains(res.Flatten(), "ARTEX_SANDBOX=required") {
		t.Fatalf("droid_annotate without context should fail closed, got %s", res.Flatten())
	}

	// With sandbox context: dispatches to ExecInSandbox.
	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{TaskID: "42", TaskDir: dir})
	_, _ = ts.screenshotTool().Call(ctx, json.RawMessage(`{"url":"https://example.com"}`), tc)
	if len(runner.last.Argv) == 0 || runner.last.Argv[0] != "bash" {
		t.Fatalf("expected web_screenshot to dispatch bash in sandbox, got argv=%v", runner.last.Argv)
	}

	res, err := ts.annotateTool().Call(ctx, json.RawMessage(`{"img":"shot.png","x":10,"y":10,"label":"tap"}`), tc)
	if err != nil || res.IsError {
		t.Fatalf("droid_annotate in sandbox failed: err=%v res=%s", err, res.Flatten())
	}
	if len(runner.last.Argv) == 0 || runner.last.Argv[0] != "python3" {
		t.Fatalf("expected droid_annotate to dispatch python3 in sandbox, got argv=%v", runner.last.Argv)
	}
}

func TestSurveyToolsNotBlockedInSandboxRequired(t *testing.T) {
	requireSandboxForTest(t)
	ts := NewToolSet(nil, "")
	res, _ := ts.surveyTool(survey.Fofa).Call(context.Background(), json.RawMessage(`{"query":"domain=\"example.com\""}`), nil)
	if strings.Contains(res.Flatten(), "ARTEX_SANDBOX=required") {
		t.Fatalf("fofa_search must not be blocked by ARTEX_SANDBOX=required, got %s", res.Flatten())
	}
}
