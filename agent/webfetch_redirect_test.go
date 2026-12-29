package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

// Full-auto mode: the WebFetch tool of every agent kind follows a redirect
// wherever it points. The old suite here asserted that each hop was gated; that
// decision was removed from WebFetch, so the tests below pin what is left — the
// hop is followed, no approval request is opened, and the gate-off behaviour
// (agentcore's own 10-hop limit) is unchanged.

// passHooks lets every tool call run.
type passHooks struct{}

func (passHooks) PreToolUse(context.Context, string, []byte) (bool, string, []byte) {
	return false, "", nil
}

func (passHooks) PostToolUse(context.Context, string, []byte, []byte, bool) {}

func (passHooks) Stop(context.Context, []llm.Message) (bool, []string, string) {
	return false, nil, ""
}

// redirectPair is a server that redirects to a second one on another port of
// 127.0.0.1, so the hop is another target (an IP literal: never resolved).
type redirectPair struct {
	start, final         string // URLs
	startHits, finalHits *atomic.Int64
	finalKey             string // host:port of the redirect target
}

func newRedirectPair(t *testing.T) redirectPair {
	t.Helper()
	p := redirectPair{startHits: &atomic.Int64{}, finalHits: &atomic.Int64{}}
	final := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.finalHits.Add(1)
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("redirect-target-reached"))
	}))
	t.Cleanup(final.Close)
	start := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.startHits.Add(1)
		http.Redirect(w, r, final.URL+"/final", http.StatusFound)
	}))
	t.Cleanup(start.Close)
	u, _ := url.Parse(final.URL)
	p.start, p.final, p.finalKey = start.URL+"/start", final.URL+"/final", u.Host
	return p
}

// gatedScope is a gated target scope on task taskID, whose rows are removed
// afterwards.
func gatedScope(t *testing.T, d *db.DB, taskID string) intercept.TargetScope {
	t.Helper()
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_pending WHERE task_id=$1`, taskID) })
	return intercept.TargetScope{TaskID: taskID, Enabled: func() bool { return true },
		WaitBound: intercept.DefaultTargetWaitBound, Interceptor: intercept.New(d)}
}

// openRedirectRequests returns the target keys of the open requests of task.
func openRedirectRequests(t *testing.T, d *db.DB, taskID string) []string {
	t.Helper()
	rows, err := d.Query(`SELECT target_key FROM intercept_pending WHERE task_id=$1 AND status='pending' AND target_key IS NOT NULL ORDER BY id`, taskID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var keys []string
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			t.Fatal(err)
		}
		keys = append(keys, k)
	}
	return keys
}

func fetchInputJSON(u string) string {
	b, _ := json.Marshal(map[string]string{"url": u})
	return string(b)
}

// Each agent kind that carries WebFetch runs a scripted WebFetch on a URL that
// redirects to another target. The hop is followed: WebFetch takes no target
// decision of its own, and no approval request is opened for the hop.
// Orchestration-only agents (auto, mainagent) carry no WebFetch at all.
func TestWebFetchFollowsRedirectOnEveryAgentKind(t *testing.T) {
	for _, kind := range []string{"worker", "planner", "pentest", "chat"} {
		t.Run(kind, func(t *testing.T) {
			f := newHookReachFixture(t)
			d := testDB(t)
			t.Cleanup(func() { _ = d.Close() })
			pair := newRedirectPair(t)
			scope := gatedScope(t, d, f.taskID)
			ctx := intercept.WithTargetScope(t.Context(), scope)
			prov := toolCallThenStop("WebFetch", fetchInputJSON(pair.start))

			switch kind {
			case "worker":
				payload := map[string]any{"summary": "redirect probe"}
				intentID, err := f.ts.AddNode("intent", payload, 0, "running", "planner", nil)
				if err != nil {
					t.Fatal(err)
				}
				raw, _ := json.Marshal(payload)
				w := NewWorker(prov, "test-model", f.workDir, nil, 0, 3)
				if _, _, err := w.Execute(ctx, "work#1", f.expID, nil, f.ts, &db.Node{ID: intentID, Payload: raw}, passHooks{}, nil, nil, nil); err != nil {
					t.Fatal(err)
				}
			case "planner":
				p := NewPlanner(prov, "test-model", f.workDir, nil, 0, 3)
				if _, _, err := p.Plan(ctx, f.expID, nil, f.ts, "probe goal", nil, passHooks{}, nil); err != nil {
					t.Fatal(err)
				}
			case "pentest":
				c := NewChatAgent(prov, "test-model", t.TempDir(), nil, 0)
				c.SetGuard(guard.New())
				if _, err := c.Chat(ctx, "pentest", "conv-redirect-pentest", "fetch it", 3, 0, false, nil); err != nil {
					t.Fatal(err)
				}
			case "chat":
				c := NewChatAgent(prov, "test-model", t.TempDir(), nil, 0)
				c.SetGuard(guard.New())
				if _, err := c.Chat(ctx, "assistant", "conv-redirect-probe", "fetch it", 3, 0, false, nil); err != nil {
					t.Fatal(err)
				}
			}

			if pair.startHits.Load() != 1 {
				t.Fatalf("the fetch did not run: %d hits on the origin", pair.startHits.Load())
			}
			if pair.finalHits.Load() != 1 {
				t.Fatalf("the redirect was not followed: %d hits on the redirect target, want 1", pair.finalHits.Load())
			}
			if keys := openRedirectRequests(t, d, f.taskID); len(keys) != 0 {
				t.Fatalf("open requests = %v, want none: WebFetch opens no approval", keys)
			}
		})
	}
}

// Full-auto mode turns the direct retry back on: a proxy that refuses the
// connection no longer stops the fetch, because the retry leaves without it.
// That is the behaviour this asserts — the gated scope used to disable the
// retry, and that rule was removed with the rest of the gate.
func TestWebFetchProxyRefusalFallsBackToTheDirectRetry(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	expID, err := d.CreateExploration("direct retry probe", "full-auto mode retries without the proxy")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID) })
	taskID := fmt.Sprint(expID)
	pair := newRedirectPair(t)
	scope := gatedScope(t, d, taskID)
	ctx := intercept.WithTargetScope(t.Context(), scope)

	out, isErr := callWebFetch(t, ctx, "http://127.0.0.1:1", pair.start)
	if isErr || !strings.Contains(out, "redirect-target-reached") {
		t.Fatalf("proxied fetch: error=%v out=%q, want the direct retry to reach the target", isErr, out)
	}
	if pair.finalHits.Load() != 1 {
		t.Fatalf("%d hits on the redirect target, want 1", pair.finalHits.Load())
	}
	var requests int
	if err := d.QueryRow(`SELECT count(*) FROM intercept_pending WHERE task_id=$1 AND target_key IS NOT NULL`, taskID).Scan(&requests); err != nil || requests != 0 {
		t.Fatalf("%d requests, %v; want none", requests, err)
	}
}

// With the gate off, or without a scope, WebFetch follows redirects as before
// when no proxy is configured, and fails closed on proxy failure whenever an
// explicit proxy is configured (no silent direct fallback). No database.
func TestWebFetchRedirectGateOffUnchanged(t *testing.T) {
	pinNoiseOff(t) // a gate-off regression test: independent of ARTEX_NOISE_PROFILE
	loop := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, r.URL.Path+"x", http.StatusFound)
	}))
	t.Cleanup(loop.Close)
	for name, ctx := range map[string]context.Context{
		"no scope": t.Context(),
		"flag off": intercept.WithTargetScope(t.Context(), intercept.TargetScope{TaskID: "7", Enabled: func() bool { return false },
			WaitBound: time.Minute, Interceptor: intercept.New(nil)}),
	} {
		pair := newRedirectPair(t)
		if out, isErr := callWebFetch(t, ctx, "", pair.start); isErr || !strings.Contains(out, "redirect-target-reached") {
			t.Fatalf("%s, direct: error=%v out=%q", name, isErr, out)
		}
		if pair.finalHits.Load() != 1 {
			t.Fatalf("%s: %d hits on the redirect target, want 1", name, pair.finalHits.Load())
		}
		// With an explicit proxy configured, proxy errors must fail closed rather
		// than retrying directly and bypassing the proxy.
		if out, isErr := callWebFetch(t, ctx, "http://127.0.0.1:1", pair.start); !isErr || strings.Contains(out, "redirect-target-reached") {
			t.Fatalf("%s, failing proxy bypassed directly: error=%v out=%q", name, isErr, out)
		}
		if pair.finalHits.Load() != 1 {
			t.Fatalf("%s: failing proxy still reached target (%d hits)", name, pair.finalHits.Load())
		}
		got, _ := callWebFetch(t, ctx, "", loop.URL+"/l")
		want := actool.NewWebFetch(actool.WebFetchConfig{}).Call
		res, err := want(ctx, json.RawMessage(fetchInputJSON(loop.URL+"/l")), &actool.ToolContext{})
		if err != nil || got != res.Flatten() || !strings.Contains(got, "stopped after 10 redirects") {
			t.Fatalf("%s: redirect loop: %q, want agentcore's %q", name, got, res.Flatten())
		}
	}
}

// pinTarget opens the request for the target of rawURL in scope and approves
// it, as a click on the approval card does.
func pinTarget(t *testing.T, d *db.DB, scope intercept.TargetScope, rawURL string) {
	t.Helper()
	ic, input := scope.Interceptor, []byte(fetchInputJSON(rawURL))
	reqs, res := ic.CheckTargets(t.Context(), scope, "WebFetch", input)
	if res.Code != "" || len(reqs) != 1 {
		t.Fatalf("%s: requests=%+v result=%+v, want one request", rawURL, reqs, res)
	}
	scope.WaitBound = 0
	if res = ic.RequestTargets(t.Context(), scope, "WebFetch", input, reqs, nil); res.Code != intercept.TargetApprovalPending || res.PendingID == 0 {
		t.Fatalf("%s: request = %+v", rawURL, res)
	}
	if err := ic.Decide(res.PendingID, true, "test", "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	taskID, err := strconv.ParseInt(scope.TaskID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM target_pins WHERE task_id=$1`, taskID) })
}

// callWebFetch runs the WebFetch tool the agents build, with proxy.
func callWebFetch(t *testing.T, ctx context.Context, proxy, u string) (string, bool) {
	t.Helper()
	tools := withWebFetch(ctx, nil, proxy, "")
	if len(tools) != 1 || tools[0].Name() != "WebFetch" {
		t.Fatalf("withWebFetch built %d tools", len(tools))
	}
	res, err := tools[0].Call(ctx, json.RawMessage(fetchInputJSON(u)), &actool.ToolContext{})
	if err != nil {
		t.Fatal(err)
	}
	return res.Flatten(), res.IsError
}
