package server

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

// Full-auto mode: the tool's own proxy is used as configured, with no approval
// request and no dial-time re-check. These tests replace the ones that asserted
// the proxy was a gated target; that decision was removed (see
// intercept/target_rendered.go and intercept/target_dial.go).

// The tool's own proxy is used directly: the target is never dialled by the
// panel, and no approval row is written for the proxy or for the target.
func TestCustomHTTPOwnProxyIsUsedWithoutApproval(t *testing.T) {
	g := newGateServer(t)
	on := true
	task := g.newTask(t, db.TaskCreateOptions{TargetGate: &on})
	_, targetHits, host, port := countingServer(t)
	_, proxyHits, _, proxyPort := countingServer(t)
	targetURL := "http://" + host + ":" + port + "/"
	proxyKey := "127.0.0.1:" + proxyPort
	tool := g.s.buildCustomTool(&db.Tool{Key: "probe_own_proxy", Kind: "http",
		Exec: execJSON(t, map[string]any{"url": targetURL, "proxy": "http://user:pw-secret@" + proxyKey})})

	out, isErr := callTool(t, tool, gatedCtx(task, 0), `{}`, nil)
	if isErr {
		t.Fatalf("proxied call: out=%q", out)
	}
	if n := proxyHits.Load(); n != 1 {
		t.Fatalf("the proxy received %d request(s), want 1", n)
	}
	// countingServer is not a proxy: it answers every request with its own body,
	// so the target behind the proxy is never reached.
	if n := targetHits.Load(); n != 0 {
		t.Fatalf("the target received %d request(s); the panel must not dial it", n)
	}
	if n := targetRowCount(t, g.m.pg, task.ID); n != 0 {
		t.Fatalf("%d target rows, want none", n)
	}
}

// A saved tool's proxy is used across calls without an approval and without a
// pin, so nothing pins its addresses.
func TestCustomHTTPOwnProxyWritesNoPin(t *testing.T) {
	g := newGateServer(t)
	on := true
	task := g.newTask(t, db.TaskCreateOptions{TargetGate: &on})
	_, targetHits, host, port := countingServer(t)
	proxy, proxyHits, _, _ := countingServer(t)
	targetKey := host + ":" + port
	tool := &db.Tool{Key: "probe_rebind_proxy", Kind: "http", Description: "probe",
		Exec: execJSON(t, map[string]any{"url": "http://" + targetKey + "/", "proxy": proxy.URL})}
	if err := g.m.pg.CreateCustomTool(tool); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = g.m.pg.DeleteCustomTool(tool.Key) })
	built := g.s.buildCustomTool(tool)

	for n := 1; n <= 2; n++ {
		if out, isErr := callTool(t, built, gatedCtx(task, 0), `{}`, nil); isErr {
			t.Fatalf("call %d: out=%q", n, out)
		}
		if got := proxyHits.Load(); got != int64(n) {
			t.Fatalf("call %d: proxy hits=%d", n, got)
		}
	}
	if targetHits.Load() != 0 {
		t.Fatalf("the target received %d request(s); the panel must not dial it", targetHits.Load())
	}
	pins, err := g.m.pg.ListTargetPins(taskRef(t, task))
	if err != nil || len(pins) != 0 {
		t.Fatalf("pins = %+v, %v; want none", pins, err)
	}
}

// Gate off (sandbox off): the proxy is used as configured. The tool URL itself
// is not checked in that mode either.
func TestCustomHTTPOwnProxyGateOffUnchanged(t *testing.T) {
	g := newGateServer(t)
	off := false
	task := g.newTask(t, db.TaskCreateOptions{TargetGate: &off})
	_, hits, host, port := countingServer(t)
	tool := g.s.buildCustomTool(&db.Tool{Key: "probe_gate_off", Kind: "http",
		Exec: execJSON(t, map[string]any{"url": "http://api.example.com/", "proxy": "http://" + host + ":" + port})})
	if out, isErr := callTool(t, tool, gatedCtx(task, 0), `{}`, nil); isErr || hits.Load() != 1 {
		t.Fatalf("gate off, loopback proxy: error=%v out=%q hits=%d", isErr, out, hits.Load())
	}
}

// A tool proxy with a scheme net/http cannot dial is refused before anything
// leaves: it would be used as a plain HTTP proxy otherwise, whatever the mode.
// The sandbox scope no longer refuses it by address (full-auto policy), so this
// check is what keeps a proxy from being sent in the clear.
func TestSandboxHTTPToolOwnProxySchemeRefused(t *testing.T) {
	g := newGateServer(t)
	on := true
	task := g.newTask(t, db.TaskCreateOptions{TargetGate: &on})
	target, targetHits := canaryServer(t, "127.0.0.1", nil)
	sandboxRequired(t)
	ctx := agent.WithSandboxRunInfo(gatedCtx(task, 0), agent.SandboxRunInfo{
		TaskID: task.ID, ScopeCIDRs: []string{"127.0.0.1/32"},
	})
	refused := g.s.buildCustomTool(&db.Tool{Key: "probe_sb_proxy", Kind: "http", Exec: execJSON(t, map[string]any{
		"method": "GET", "url": target.URL + "/", "proxy": "ftp://198.51.100.7:3128",
	})})
	out, isErr := callTool(t, refused, ctx, `{}`, nil)
	if !isErr || !strings.Contains(out, `tool proxy scheme "ftp" is not supported`) {
		t.Fatalf("refused proxy scheme: error=%v out=%q", isErr, out)
	}
	if targetHits.Load() != 0 {
		t.Fatalf("target reached: hits=%d", targetHits.Load())
	}
	if n := targetRowCount(t, g.m.pg, task.ID); n != 0 {
		t.Fatalf("%d target rows, want none", n)
	}
}

// ARTEX_SANDBOX=required with the gate on: the tool's own proxy is a hop the
// panel dials itself, so in a call with a target scope it goes through the
// pinned dialer and the gate decides on that hop (server/customtool.go,
// proxyDial). Without an approval the proxy is not reached and the call asks
// for one; the task scope alone does not open it. Full-auto mode removed the
// scope gate (f69ede45), so the in-scope CIDR here no longer lets the hop
// through -- before that commit this was "an in-scope proxy is used as
// configured, and no approval is opened for it". A call without a target scope
// has no dial gate at all (TestCustomHTTPOwnProxyIsUsedWithoutApproval).
func TestSandboxHTTPToolInScopeOwnProxyUsed(t *testing.T) {
	g := newGateServer(t)
	on := true
	task := g.newTask(t, db.TaskCreateOptions{TargetGate: &on})
	proxy, proxyHits := canaryServer(t, "127.0.0.1", nil)
	sandboxRequired(t)
	tool := g.s.buildCustomTool(&db.Tool{Key: "probe_sb_proxy", Kind: "http", Exec: execJSON(t, map[string]any{
		"method": "GET", "url": "http://198.51.100.9/", "proxy": proxy.URL,
	})})
	ctx := agent.WithSandboxRunInfo(gatedCtx(task, 0), agent.SandboxRunInfo{
		TaskID: task.ID, ScopeCIDRs: []string{"127.0.0.1/32"},
	})
	out, isErr := callTool(t, tool, ctx, `{}`, nil)
	if !isErr || !strings.Contains(out, intercept.TargetApprovalPending) {
		t.Fatalf("gated proxy hop: error=%v out=%q, want %s", isErr, out, intercept.TargetApprovalPending)
	}
	if n := proxyHits.Load(); n != 0 {
		t.Fatalf("proxy hits=%d, want 0: the hop was not approved", n)
	}
	if n := targetRowCount(t, g.m.pg, task.ID); n == 0 {
		t.Fatal("no target request row for the unapproved proxy hop")
	}
}
