package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

func TestSecretScanAndArtifactHashConfinedToWorkRoot(t *testing.T) {
	base := t.TempDir()
	ws := filepath.Join(base, "run1")
	outside := filepath.Join(base, "outside-secret.txt")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(outside, []byte("AWS_ACCESS_KEY=AKIAIOSFODNN7EXAMPLE"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, "ok.txt"), []byte("token=ghp_1234567890123456789012345"), 0o600); err != nil {
		t.Fatal(err)
	}
	sym := filepath.Join(ws, "link.txt")
	_ = os.Symlink(outside, sym)

	ts := NewToolSet(nil, "")
	ts.SetWorkBase(base)
	tc := &actool.ToolContext{WorkingDir: ws}

	for _, tool := range []actool.CoreTool{ts.secretScanTool(), ts.artifactHashTool()} {
		// Empty working dir -> fail closed.
		res, err := tool.Call(context.Background(), json.RawMessage(`{"path":"ok.txt"}`), nil)
		if err != nil || !res.IsError {
			t.Fatalf("%s with nil ToolContext should fail closed, got err=%v res=%s", tool.Name(), err, res.Flatten())
		}
		// Absolute path outside workspace -> refused.
		inAbs, _ := json.Marshal(map[string]string{"path": outside})
		res, err = tool.Call(context.Background(), inAbs, tc)
		if err != nil || !res.IsError {
			t.Fatalf("%s with outside path should fail closed, got err=%v res=%s", tool.Name(), err, res.Flatten())
		}
		// Traversal .. -> refused.
		res, err = tool.Call(context.Background(), json.RawMessage(`{"path":"../outside-secret.txt"}`), tc)
		if err != nil || !res.IsError {
			t.Fatalf("%s with traversal should fail closed, got err=%v res=%s", tool.Name(), err, res.Flatten())
		}
		// Symlink -> refused.
		res, err = tool.Call(context.Background(), json.RawMessage(`{"path":"link.txt"}`), tc)
		if err != nil || !res.IsError {
			t.Fatalf("%s with symlink should fail closed, got err=%v res=%s", tool.Name(), err, res.Flatten())
		}
		// Regular file inside workspace -> allowed.
		res, err = tool.Call(context.Background(), json.RawMessage(`{"path":"ok.txt"}`), tc)
		if err != nil || res.IsError {
			t.Fatalf("%s on regular workspace file failed: err=%v res=%s", tool.Name(), err, res.Flatten())
		}
	}
}

func TestNativeNetworkToolsBlockedWhenSandboxRequired(t *testing.T) {
	requireSandboxForTest(t)
	ts := NewToolSet(nil, "")

	for _, tc := range []struct {
		tool actool.CoreTool
		in   string
	}{
		{ts.dnsLookupTool(), `{"host":"example.com"}`},
		{ts.tlsInspectTool(), `{"host":"example.com","port":443}`},
		{ts.wafDetectTool(), `{"url":"https://example.com"}`},
	} {
		res, err := tc.tool.Call(context.Background(), json.RawMessage(tc.in), nil)
		if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "ARTEX_SANDBOX=required") {
			t.Fatalf("%s should fail closed in sandbox-required mode, got err=%v res=%s", tc.tool.Name(), err, res.Flatten())
		}
	}
}

func TestWAFDetectDoesNotFollowRedirects(t *testing.T) {
	requireSandboxOffForTest(t)
	var hitTarget atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hitTarget.Store(true)
		w.WriteHeader(200)
	}))
	defer target.Close()

	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer redir.Close()

	ts := NewToolSet(nil, "")
	in, _ := json.Marshal(map[string]string{"url": redir.URL})
	res, err := ts.wafDetectTool().Call(context.Background(), in, nil)
	if err != nil || res.IsError {
		t.Fatalf("waf_detect failed: %v %s", err, res.Flatten())
	}
	if hitTarget.Load() {
		t.Fatal("waf_detect followed redirect to target server")
	}
	if !strings.Contains(res.Flatten(), `"status_code": 302`) && !strings.Contains(res.Flatten(), `"status_code":302`) {
		t.Fatalf("expected 302 status_code, got %s", res.Flatten())
	}
}

func TestLegacyHostToolsBlockIsolationEscape(t *testing.T) {
	base := t.TempDir()
	ws := filepath.Join(base, "run1")
	outside := filepath.Join(base, "secret.txt")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(outside, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}

	ts := NewToolSet(nil, "")
	ts.SetWorkBase(base)
	ts.SetDroidDir(ws)
	tc := &actool.ToolContext{WorkingDir: ws}

	// bind_finding_evidence refuses outside path.
	inBind, _ := json.Marshal(map[string]any{"finding_id": 1, "kind": "file", "path": outside, "note": "x"})
	res, err := ts.bindFindingEvidence().Call(context.Background(), inBind, tc)
	if err != nil || !res.IsError {
		t.Fatalf("bind_finding_evidence should reject outside path, got err=%v res=%s", err, res.Flatten())
	}

	// fridaResolveScript refuses outside path.
	if _, _, ferr := ts.fridaResolveScript(ws, outside); ferr == nil {
		t.Fatal("fridaResolveScript should reject outside path")
	}

	// Sandbox-required blocks host-side execution tools.
	requireSandboxForTest(t)
	if _, ferr := fridaRun(5, "--version"); ferr == nil || !strings.Contains(ferr.Error(), "ARTEX_SANDBOX=required") {
		t.Fatalf("fridaRun should be blocked in sandbox-required mode, got %v", ferr)
	}
	res, _ = ts.annotateTool().Call(context.Background(), json.RawMessage(`{"img":"shot.png","x":10,"y":10,"label":"tap"}`), tc)
	if !res.IsError {
		t.Fatalf("droid_annotate should fail closed in sandbox-required mode: %s", res.Flatten())
	}
	res, _ = ts.screenshotTool().Call(context.Background(), json.RawMessage(`{"url":"https://example.com"}`), tc)
	if !res.IsError {
		t.Fatalf("web_screenshot should fail closed in sandbox-required mode: %s", res.Flatten())
	}
	res, _ = ts.runPocVerifyTool().Call(context.Background(), json.RawMessage(`{"poc_id":1,"target":"https://example.com"}`), tc)
	if !res.IsError {
		t.Fatalf("run_poc_verify should fail closed in sandbox-required mode: %s", res.Flatten())
	}
}

type fakeReconSandboxRunner struct {
	lastReq sandbox.ExecRequest
	resp    sandbox.ExecResponse
	err     error
}

func (f *fakeReconSandboxRunner) Exec(_ context.Context, _ string, req sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	f.lastReq = req
	return f.resp, f.err
}

func TestNativeNetworkToolsRouteThroughSandbox(t *testing.T) {
	prev := CurrentSandboxExecutor()
	t.Cleanup(func() { SetSandboxExecutor(prev) })

	runner := &fakeReconSandboxRunner{}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner})
	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{TaskID: "12", TaskDir: t.TempDir()})
	ts := NewToolSet(nil, "")

	runner.resp = sandbox.ExecResponse{
		ExitCode: 0,
		Stdout:   `{"host":"example.com","a":["93.184.216.34"],"txt":["v=spf1 -all"]}` + "\n",
	}
	res, err := ts.dnsLookupTool().Call(ctx, json.RawMessage(`{"host":"example.com"}`), nil)
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), `"execution":"sandbox"`) || len(runner.lastReq.Argv) == 0 || runner.lastReq.Argv[0] != "dnsx" {
		t.Fatalf("dns_lookup sandbox routing failed: err=%v isErr=%v argv=%v res=%s", err, res.IsError, runner.lastReq.Argv, res.Flatten())
	}

	runner.resp = sandbox.ExecResponse{
		ExitCode: 0,
		Stdout:   `{"tls_version":"TLSv1.3","cipher":"TLS_AES_128_GCM_SHA256","subject_dn":"CN=example.com","issuer_dn":"CN=CA","subject_an":["example.com"]}` + "\n",
	}
	res, err = ts.tlsInspectTool().Call(ctx, json.RawMessage(`{"host":"example.com","port":443}`), nil)
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), `"execution":"sandbox"`) || runner.lastReq.Argv[0] != "tlsx" {
		t.Fatalf("tls_inspect sandbox routing failed: err=%v isErr=%v argv=%v res=%s", err, res.IsError, runner.lastReq.Argv, res.Flatten())
	}

	runner.resp = sandbox.ExecResponse{
		ExitCode: 0,
		Stdout:   "HTTP/1.1 200 OK\r\nServer: cloudflare\r\n\r\n<html>ok</html>",
	}
	res, err = ts.wafDetectTool().Call(ctx, json.RawMessage(`{"url":"https://example.com"}`), nil)
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), `"execution":"sandbox"`) || !strings.Contains(res.Flatten(), `"server":"cloudflare"`) || runner.lastReq.Argv[0] != "curl" {
		t.Fatalf("waf_detect sandbox routing failed: err=%v isErr=%v argv=%v res=%s", err, res.IsError, runner.lastReq.Argv, res.Flatten())
	}
}

func TestLegacyPanelToolsBlockedWhenSandboxRequired(t *testing.T) {
	base := t.TempDir()
	ws := filepath.Join(base, "ws")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(base, "jwt.key")
	if err := os.WriteFile(outside, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	ts := NewToolSet(nil, "")
	ts.SetWorkBase(base)
	ts.SetDroidDir(ws)
	tc := &actool.ToolContext{WorkingDir: ws}

	// Path traversal blocked even when sandbox is off.
	requireSandboxOffForTest(t)
	res, _ := ts.droidPushTool().Call(context.Background(), json.RawMessage(`{"local_path":"`+outside+`","device_path":"/data/local/tmp/x"}`), tc)
	if !res.IsError {
		t.Fatalf("droid_file_push should reject outside path: %s", res.Flatten())
	}

	var droidUnpack actool.CoreTool
	for _, ft := range ts.fridaTools() {
		if ft.Name() == "droid_unpack" {
			droidUnpack = ft
			break
		}
	}
	if droidUnpack == nil {
		t.Fatal("droid_unpack not found in fridaTools")
	}

	requireSandboxForTest(t)
	for _, call := range []struct {
		tool actool.CoreTool
		in   string
	}{
		{ts.repeaterSend(), `{"raw":"GET / HTTP/1.1\nHost: example.com\n\n"}`},
		{ts.repeaterCapture(), `{"raw":"GET / HTTP/1.1\nHost: example.com\n\n","note":"test"}`},
		{ts.webshellExec(), `{"url":"https://example.com/s.php","password":"p"}`},
		{ts.droidDevicesTool(), `{}`},
		{ts.droidShellTool(), `{"cmd":"id"}`},
		{droidUnpack, `{"app":"com.example"}`},
	} {
		r, err := call.tool.Call(context.Background(), json.RawMessage(call.in), tc)
		if err != nil || !r.IsError {
			t.Fatalf("%s should fail closed in sandbox-required mode: err=%v res=%s", call.tool.Name(), err, r.Flatten())
		}
	}
}
