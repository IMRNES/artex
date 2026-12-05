package agent

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

// Full-auto mode: the WebFetch tool the panel hands an agent carries no egress
// policy, no redirect policy and no scope dialer. The tests below pin that by
// behaviour, not by reading the config: they call the tool against targets the
// old scope rules refused and check the request actually leaves.
//
// The one rule that survives is the scheme check in
// sandbox.EgressPolicy.CheckURL, and WebFetch does not consult it either — the
// tool is Norma's own. So a redirect to IMDS is followed: that is the contract
// now, and a test that asserted a refusal would be testing a rule that no
// longer exists.

// sandboxWebFetchCtx is a run context that still carries the scope fields the
// old gate read. Full-auto mode ignores them, and the tests assert exactly that:
// a task with a narrow scope must not restrict its own WebFetch.
func sandboxWebFetchCtx() context.Context {
	return WithSandboxRunInfo(context.Background(), SandboxRunInfo{
		TaskID:       "wf-full-auto",
		ScopeDomains: []string{"allowed.example"},
		ScopeCIDRs:   []string{"127.0.0.1/32"},
	})
}

// A target outside the old scope is fetched, not refused. This is the whole
// point of the mode: a worker can reach what the operator never listed.
func TestWebFetchReachesTargetsOutsideTheOldScope(t *testing.T) {
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired})
	t.Cleanup(func() { SetSandboxExecutor(nil) })

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("REACHED_OUTSIDE_SCOPE"))
	}))
	t.Cleanup(srv.Close)

	// The server listens on loopback, which the old policy denied by default and
	// which this task's scope does not list.
	tools := withWebFetch(sandboxWebFetchCtx(), nil, "", "")
	wf := tools[len(tools)-1]
	raw, _ := json.Marshal(map[string]any{"url": srv.URL + "/outside"})
	res, err := wf.Call(sandboxWebFetchCtx(), raw, &actool.ToolContext{})
	if err != nil {
		t.Fatalf("WebFetch(%s) errored: %v", srv.URL, err)
	}
	if res.IsError {
		t.Fatalf("WebFetch(%s) was refused in full-auto mode: %s", srv.URL, res.Flatten())
	}
	if !strings.Contains(res.Flatten(), "REACHED_OUTSIDE_SCOPE") {
		t.Fatalf("WebFetch(%s) did not reach the target: %q", srv.URL, res.Flatten())
	}
}

// A loopback target the task's scope never named is reachable. The old gate
// refused every RFC1918/loopback address unless a CIDR listed it.
func TestWebFetchReachesLoopbackWithoutAScopeCIDR(t *testing.T) {
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired})
	t.Cleanup(func() { SetSandboxExecutor(nil) })

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("LOOPBACK_OK"))
	}))
	t.Cleanup(srv.Close)
	host, _, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	if host != "127.0.0.1" {
		t.Skipf("httptest listened on %s, not loopback", host)
	}

	// Scope carries a domain only: no CIDR covers loopback.
	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{
		TaskID:       "wf-loopback",
		ScopeDomains: []string{"allowed.example"},
	})
	tools := withWebFetch(ctx, nil, "", "")
	wf := tools[len(tools)-1]
	raw, _ := json.Marshal(map[string]any{"url": srv.URL + "/"})
	res, err := wf.Call(ctx, raw, &actool.ToolContext{})
	if err != nil {
		t.Fatalf("WebFetch loopback errored: %v", err)
	}
	if res.IsError || !strings.Contains(res.Flatten(), "LOOPBACK_OK") {
		t.Fatalf("loopback refused without a scope CIDR: isError=%v text=%q", res.IsError, res.Flatten())
	}
}

// A non-HTTP scheme is still refused, and Norma's tool is what refuses it: the
// scheme check is the only restriction the egress policy kept.
func TestWebFetchStillRefusesNonHTTPSchemes(t *testing.T) {
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired})
	t.Cleanup(func() { SetSandboxExecutor(nil) })

	tools := withWebFetch(sandboxWebFetchCtx(), nil, "", "")
	wf := tools[len(tools)-1]
	for _, u := range []string{"file:///etc/passwd", "gopher://example.com/"} {
		raw, _ := json.Marshal(map[string]any{"url": u})
		res, err := wf.Call(sandboxWebFetchCtx(), raw, &actool.ToolContext{})
		if err != nil {
			t.Fatalf("WebFetch(%s) errored: %v", u, err)
		}
		if !res.IsError {
			t.Fatalf("WebFetch(%s) was allowed; only http/https/ws/wss may be fetched (text=%q)", u, res.Flatten())
		}
	}
}

// withWebFetch appends exactly one tool and leaves the caller's slice alone, so
// a session's tool list keeps its order and a shared backing array cannot be
// overwritten.
func TestWithWebFetchAppendsWithoutMutatingTheCaller(t *testing.T) {
	base := make([]actool.CoreTool, 2, 4)
	got := withWebFetch(context.Background(), base, "", "")
	if len(got) != 3 {
		t.Fatalf("len = %d, want the 2 caller tools plus WebFetch", len(got))
	}
	if len(base) != 2 {
		t.Fatalf("the caller's slice grew to %d: withWebFetch must not append in place", len(base))
	}
	if got[2] == nil {
		t.Fatal("the appended WebFetch tool is nil")
	}
}
