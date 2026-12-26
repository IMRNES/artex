package agent

// sandbox_http.go — one HTTP request performed from inside the task sandbox in
// ARTEX_SANDBOX=required mode. The panel host has no route to the target there:
// the sandbox's only egress is its task egress proxy (the runner injects
// HTTP_PROXY/HTTPS_PROXY), which enforces the task scope, and the target gate
// runs on the tool call before it reaches here. Everything that used to be a
// host-side HTTP client for the exploit chain (webshell client, fingerprint,
// auto_escalate deploy, server-side webshell verify) routes through this.
//
// The request body is written to a file in the task workspace (mirrored to
// /workspace inside the sandbox by the runner before exec) so request and
// response sizes are not bound by argv or stdout limits; the python helper
// reads the file, performs the request, and writes the response body to a
// second file in the same directory.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/sandbox"
)

const sandboxHTTPRequestScript = `
import base64, json, ssl, sys, urllib.error, urllib.request

method, url_b64, hdrs_b64, req_name, resp_name, timeout_s, limit_s = sys.argv[1:8]
result = {}
try:
    url = base64.b64decode(url_b64).decode("utf-8")
    headers = json.loads(base64.b64decode(hdrs_b64).decode("utf-8") or "{}")
    timeout = float(timeout_s)
    limit = int(limit_s)
    data = None
    if method not in ("GET", "HEAD", "DELETE", "OPTIONS"):
        with open(req_name, "rb") as f:
            data = f.read()
    req = urllib.request.Request(url, data=data, method=method)
    for k, v in headers.items():
        req.add_header(k, v)
    ctx = ssl._create_unverified_context()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler(), urllib.request.HTTPSHandler(context=ctx))
    status = 0
    rh = {}
    body = b""
    try:
        resp = opener.open(req, timeout=timeout)
        status = resp.status
        rh = {k: v for k, v in resp.headers.items()}
        body = resp.read(limit)
    except urllib.error.HTTPError as e:
        status = e.code
        rh = {k: v for k, v in e.headers.items()}
        body = e.read(limit)
    with open(resp_name, "wb") as f:
        f.write(body)
    result = {"status": status, "headers": rh, "bytes": len(body)}
except Exception as e:
    result = {"error": str(e)}
print(json.dumps(result))
`

// SandboxHTTPResponse is the outcome of one sandbox HTTP request.
type SandboxHTTPResponse struct {
	Status  int
	Headers map[string]string
	Body    []byte
}

// sandboxHTTPFileName maps a workspace-relative name to the host path the
// runner mirrors, validating the name cannot escape TaskDir.
func sandboxHTTPPath(taskDir, name string) (string, error) {
	if strings.TrimSpace(taskDir) == "" {
		return "", errors.New("task sandbox has no workspace directory")
	}
	if name == "" || strings.ContainsAny(name, `/\`) || name == "." || name == ".." {
		return "", fmt.Errorf("invalid sandbox workspace file name %q", name)
	}
	return filepath.Join(taskDir, name), nil
}

// sandboxHTTPRequest performs one HTTP request inside the task sandbox. It
// fails closed in ARTEX_SANDBOX=required mode when the context carries no task
// sandbox (standalone chat, #805) — the message keeps the ARTEX_SANDBOX=required
// wording other sandbox times use so an operator sees the mode, not a retry
// loop. When not in required mode it is an error too; callers use the host
// client path there.
func sandboxHTTPRequest(ctx context.Context, method, targetURL string, headers map[string]string, body []byte, timeout time.Duration, limit int64) (*SandboxHTTPResponse, error) {
	if !SandboxRequired() {
		return nil, errors.New("sandbox HTTP request requires ARTEX_SANDBOX=required mode")
	}
	if _, ok := SandboxRunInfoFromContext(ctx); !ok {
		return nil, fmt.Errorf("ARTEX_SANDBOX=required: no task sandbox context for this conversation (no local fallback)")
	}
	info, err := CurrentSandboxRunInfo(ctx)
	if err != nil {
		return nil, err
	}
	if limit <= 0 || limit > 64<<20 {
		limit = 8 << 20
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	timeoutMS := int(timeout/time.Millisecond) + 15000
	if timeoutMS > sandbox.MaxTimeoutMS-20000 {
		timeoutMS = sandbox.MaxTimeoutMS - 20000
	}
	id := newBashExecID()
	reqName := ".artex-http-req-" + id + ".bin"
	respName := ".artex-http-resp-" + id + ".bin"
	reqPath, err := sandboxHTTPPath(info.TaskDir, reqName)
	if err != nil {
		return nil, err
	}
	if len(body) > 0 {
		if err := os.WriteFile(reqPath, body, 0o600); err != nil {
			return nil, fmt.Errorf("cannot write the request body into the task workspace: %w", err)
		}
		defer os.Remove(reqPath)
	}
	if headers == nil {
		headers = map[string]string{}
	}
	hdrsJSON, err := json.Marshal(headers)
	if err != nil {
		return nil, fmt.Errorf("cannot encode request headers: %w", err)
	}
	argv := []string{
		"python3", "-c", sandboxHTTPRequestScript,
		strings.ToUpper(method),
		base64.StdEncoding.EncodeToString([]byte(targetURL)),
		base64.StdEncoding.EncodeToString(hdrsJSON),
		reqName, respName,
		strconv.FormatFloat(timeout.Seconds(), 'f', 3, 64),
		strconv.FormatInt(limit, 10),
	}
	resp, err := ExecInSandbox(ctx, argv, "", timeoutMS, nil)
	if err != nil {
		return nil, err
	}
	if resp.TimedOut {
		return nil, errors.New("the request timed out inside the sandbox")
	}
	out := strings.TrimSpace(resp.Stdout)
	if out == "" {
		msg := strings.TrimSpace(resp.Stderr)
		if msg == "" {
			msg = fmt.Sprintf("exit code %d", resp.ExitCode)
		}
		return nil, fmt.Errorf("sandbox HTTP helper produced no output: %s", msg)
	}
	if i := strings.LastIndexByte(out, '\n'); i >= 0 {
		out = out[i+1:]
	}
	var parsed struct {
		Status  int               `json:"status"`
		Headers map[string]string `json:"headers"`
		Err     string            `json:"error"`
	}
	if err := json.Unmarshal([]byte(out), &parsed); err != nil {
		return nil, fmt.Errorf("sandbox HTTP helper returned invalid output: %w", err)
	}
	respPath, err := sandboxHTTPPath(info.TaskDir, respName)
	if err != nil {
		return nil, err
	}
	defer os.Remove(respPath)
	if parsed.Err != "" {
		// The helper writes the response file before printing an error only on
		// failure paths; nothing to remove if it never wrote it.
		return nil, errors.New(parsed.Err)
	}
	raw, err := os.ReadFile(respPath)
	if err != nil {
		return nil, fmt.Errorf("cannot read the sandbox response body: %w", err)
	}
	out2 := &SandboxHTTPResponse{Status: parsed.Status, Headers: parsed.Headers, Body: raw}
	if out2.Headers == nil {
		out2.Headers = map[string]string{}
	}
	return out2, nil
}

// SandboxHTTPRequest exports sandboxHTTPRequest for the server package
// (auto_escalate deploy callback, webshell verify hook).
func SandboxHTTPRequest(ctx context.Context, method, targetURL string, headers map[string]string, body []byte, timeout time.Duration, limit int64) (*SandboxHTTPResponse, error) {
	return sandboxHTTPRequest(ctx, method, targetURL, headers, body, timeout, limit)
}

// WebshellSandboxSender adapts sandboxHTTPRequest to the webshell.Client
// SandboxSender callback shape (POST, browser headers supplied by the client).
// Exported so the server's webshell verify hook can wire it onto its client.
func WebshellSandboxSender() func(ctx context.Context, targetURL string, headers map[string]string, body []byte, timeout time.Duration, limit int64) (status int, respHeaders map[string]string, respBody []byte, err error) {
	return func(ctx context.Context, targetURL string, headers map[string]string, body []byte, timeout time.Duration, limit int64) (int, map[string]string, []byte, error) {
		res, err := sandboxHTTPRequest(ctx, "POST", targetURL, headers, body, timeout, limit)
		if err != nil {
			return 0, nil, nil, err
		}
		return res.Status, res.Headers, res.Body, nil
	}
}
