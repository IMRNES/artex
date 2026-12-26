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

func (f *fakeReconSandboxRunner) CancelExec(context.Context, string, string) error { return nil }

func TestNativeNetworkToolsRouteThroughSandbox(t *testing.T) {
	prev := CurrentSandboxExecutor()
	t.Cleanup(func() { SetSandboxExecutor(prev) })

	runner := &fakeReconSandboxRunner{}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner})
	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{TaskID: "12", TaskDir: t.TempDir()})
	ts := NewToolSet(nil, "")

	runner.resp = sandbox.ExecResponse{
		ExitCode: 0,
		Stdout:   `{"host":"example.com","a":["93.184.216.34"],"txt":["v=spf1 -all"],"dmarc_txt":["v=DMARC1; p=reject"]}` + "\n",
	}
	res, err := ts.dnsLookupTool().Call(ctx, json.RawMessage(`{"host":"example.com"}`), nil)
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), `"execution":"sandbox"`) || !strings.Contains(res.Flatten(), `"has_dmarc":true`) || len(runner.lastReq.Argv) != 5 || runner.lastReq.Argv[0] != "sh" || runner.lastReq.Argv[4] != "example.com" {
		t.Fatalf("dns_lookup sandbox routing failed: err=%v isErr=%v argv=%v res=%s", err, res.IsError, runner.lastReq.Argv, res.Flatten())
	}

	runner.resp = sandbox.ExecResponse{
		ExitCode: 0,
		Stdout:   "A:93.184.216.34\nDMARC:v=DMARC1; p=reject\n",
	}
	res, err = ts.dnsLookupTool().Call(ctx, json.RawMessage(`{"host":"example.com"}`), nil)
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), `"93.184.216.34"`) || !strings.Contains(res.Flatten(), `"has_dmarc":true`) {
		t.Fatalf("dns_lookup fallback line parsing failed: err=%v isErr=%v res=%s", err, res.IsError, res.Flatten())
	}

	runner.resp = sandbox.ExecResponse{
		ExitCode: 0,
		Stdout:   `{"tls_version":"TLSv1.3","cipher":"TLS_AES_128_GCM_SHA256","subject_dn":"CN=example.com","issuer_dn":"CN=CA","subject_an":["example.com"]}` + "\n",
	}
	res, err = ts.tlsInspectTool().Call(ctx, json.RawMessage(`{"host":"example.com","port":443}`), nil)
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), `"execution":"sandbox"`) || len(runner.lastReq.Argv) != 6 || runner.lastReq.Argv[0] != "sh" || runner.lastReq.Argv[4] != "example.com" || runner.lastReq.Argv[5] != "443" {
		t.Fatalf("tls_inspect sandbox routing failed: err=%v isErr=%v argv=%v res=%s", err, res.IsError, runner.lastReq.Argv, res.Flatten())
	}

	runner.resp = sandbox.ExecResponse{
		ExitCode: 0,
		Stdout:   "HTTP/1.1 200 OK\r\nServer: cloudflare\r\n\r\n<html>ok</html>",
	}
	res, err = ts.wafDetectTool().Call(ctx, json.RawMessage(`{"url":"https://example.com"}`), nil)
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), `"execution":"sandbox"`) || !strings.Contains(res.Flatten(), `"server":"cloudflare"`) || len(runner.lastReq.Argv) != 5 || runner.lastReq.Argv[0] != "sh" || runner.lastReq.Argv[4] != "https://example.com" {
		t.Fatalf("waf_detect sandbox routing failed: err=%v isErr=%v argv=%v res=%s", err, res.IsError, runner.lastReq.Argv, res.Flatten())
	}
}

func TestSandboxReconFallbackScriptsExecuteWithoutBinaries(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not installed")
	}
	// Restrict PATH to standard system bins so dnsx/tlsx/curl are absent (forces python3/dig/getent fallbacks).
	minPath := "/usr/bin:/bin"
	env := []string{"PATH=" + minPath}

	dnsCmd := exec.Command("sh", "-c", sandboxDNSScript, "_", "localhost")
	dnsCmd.Env = env
	dnsOut, err := dnsCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("sandboxDNSScript failed: %v\n%s", err, string(dnsOut))
	}
	var dnsJSON struct {
		A    []string `json:"a"`
		AAAA []string `json:"aaaa"`
	}
	if err := json.Unmarshal(dnsOut, &dnsJSON); err != nil || (len(dnsJSON.A) == 0 && len(dnsJSON.AAAA) == 0) {
		t.Fatalf("sandboxDNSScript unexpected output: err=%v out=%s", err, string(dnsOut))
	}

	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer tlsSrv.Close()
	host, port, _ := net.SplitHostPort(strings.TrimPrefix(tlsSrv.URL, "https://"))
	tlsCmd := exec.Command("sh", "-c", sandboxTLSScript, "_", host, port)
	tlsCmd.Env = env
	tlsOut, err := tlsCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("sandboxTLSScript failed: %v\n%s", err, string(tlsOut))
	}
	var tlsJSON struct {
		TLSVersion string `json:"tls_version"`
		Cipher     string `json:"cipher"`
	}
	if err := json.Unmarshal(tlsOut, &tlsJSON); err != nil || tlsJSON.TLSVersion == "" || tlsJSON.Cipher == "" {
		t.Fatalf("sandboxTLSScript unexpected output: err=%v out=%s", err, string(tlsOut))
	}

	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://evil.example/", http.StatusFound)
	}))
	defer httpSrv.Close()
	// Force python3 fallback by using a PATH without curl (only python3 symlinked).
	pyBinDir := t.TempDir()
	pyPath, _ := exec.LookPath("python3")
	if err := os.Symlink(pyPath, filepath.Join(pyBinDir, "python3")); err != nil {
		t.Fatal(err)
	}
	wafCmd := exec.Command("/bin/sh", "-c", sandboxWAFScript, "_", httpSrv.URL)
	wafCmd.Env = []string{"PATH=" + pyBinDir}
	wafOut, err := wafCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("sandboxWAFScript failed: %v\n%s", err, string(wafOut))
	}
	if !strings.HasPrefix(string(wafOut), "HTTP/1.1 302 ") {
		t.Fatalf("sandboxWAFScript should not follow redirects, got:\n%s", string(wafOut))
	}
}

func TestWorkRootMapsSandboxWorkspacePathSafely(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "tasks", "31", "i25856")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	scanFile := filepath.Join(dir, "scan.xml")
	if err := os.WriteFile(scanFile, []byte("<nmaprun/>"), 0o644); err != nil {
		t.Fatal(err)
	}

	w, err := openWorkRoot(base, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()

	if got, err := w.rel("/workspace/i25856/scan.xml"); err != nil || got != "scan.xml" {
		t.Fatalf("w.rel(/workspace/i25856/scan.xml) = (%q, %v), want (scan.xml, nil)", got, err)
	}
	if got, err := w.rel("/workspace/i25856"); err != nil || got != "." {
		t.Fatalf("w.rel(/workspace/i25856) = (%q, %v), want (., nil)", got, err)
	}
	f, err := openScanOutputInBase(base, dir, "/workspace/i25856/scan.xml")
	if err != nil {
		t.Fatalf("openScanOutputInBase(/workspace/i25856/scan.xml) failed: %v", err)
	}
	_ = f.Close()

	for _, bad := range []string{
		"/workspace/i25857/secret.txt",
		"/workspace/i25856/../../etc/passwd",
		"/etc/passwd",
	} {
		if got, err := w.rel(bad); err == nil {
			t.Fatalf("w.rel(%q) = %q, want error", bad, got)
		}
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
