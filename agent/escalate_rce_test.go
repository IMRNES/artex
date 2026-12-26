package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

// escalateRCE in ARTEX_SANDBOX=required mode sends the command through the
// caller-supplied HTTP request shape from inside the task sandbox and only
// reports confirmation when the response carries uid= output.
func TestEscalateRCESendsSandboxRequestAndConfirmsOnlyOnUID(t *testing.T) {
	dir := t.TempDir()
	runner := &httpSandboxRunner{dir: dir, status: 200, body: []byte("uid=0(root) gid=0(root) groups=0(root)")}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner})
	t.Cleanup(func() { SetSandboxExecutor(nil) })
	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{TaskID: "7", TaskDir: dir, ScopeDomains: []string{"example.com"}})
	t.Cleanup(func() { SetEscalateHooks(nil, nil) })
	SetEscalateHooks(nil, nil)

	ts := NewToolSet(nil, "")
	params, _ := json.Marshal(map[string]any{
		"http_method": "POST",
		"http_url":    "https://example.com/cgi-run?c={PAYLOAD}",
		"http_body":   "cmd={PAYLOAD}",
	})
	in, _ := json.Marshal(map[string]any{
		"vuln_type":  "rce",
		"target_url": "https://example.com/cgi-run",
		"params":     json.RawMessage(params),
	})
	res, err := ts.autoEscalateTool().Call(ctx, in, &actool.ToolContext{})
	if err != nil || res.IsError {
		t.Fatalf("auto_escalate rce in sandbox mode: err=%v res=%s", err, res.Flatten())
	}
	out := res.Flatten()
	if !strings.Contains(out, "Command execution confirmed") {
		t.Fatalf("rce output = %s, want confirmation", out)
	}
	if runner.last.Argv == nil || runner.last.Argv[0] != "python3" || runner.last.Argv[3] != "POST" {
		t.Fatalf("rce request did not run inside the sandbox: argv=%v", runner.last.Argv)
	}
	if !strings.Contains(string(runner.reqBody), "cmd=echo id") {
		t.Fatalf("request body in workspace = %q, want cmd=echo id (default template)", runner.reqBody)
	}
}
