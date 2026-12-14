package agent

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
)

// WebFetch in a sandboxed run carries no egress gate of its own: it is the
// governed wrapper around Norma's tool (agent/webfetch.go), and the target gate
// decides whether a URL may be reached. Full-auto mode admits every address, so
// a fetch with no proxy reaches its target with no grant at all.
//
// This test used to assert the opposite at both the URL check and the dial: no
// task context, an unreadable scope and a withdrawn grant each refused the call
// with "sandbox WebFetch blocked". Those refusals are gone with the scope gate.
// What still refuses, and is what the subtests pin, is the sandbox egress policy
// seam the panel's own tools use (SandboxEgressPolicy): a scope read that fails
// refuses rather than reusing the last grant, and a block rule read on that same
// refresh refuses the address.
//
// The name is the one it had before f69ede45, when a current grant really was
// required at both points; it is kept so the test's history stays findable.
func TestSandboxWebFetchWithoutProxyRequiresCurrentGrant(t *testing.T) {
	requireSandboxForTest(t)
	pinNoiseOff(t)
	pair := newRedirectPair(t)

	// reached is the shipped behaviour: the fetch goes to the origin and follows
	// the hop, with nothing consulted about scope.
	reached := func(t *testing.T, ctx context.Context) {
		t.Helper()
		body, failed := callWebFetch(t, ctx, "", pair.start)
		if failed || !strings.Contains(body, "redirect-target-reached") {
			t.Fatalf("WebFetch error=%v body=%q, want the target reached: full-auto mode denies no address", failed, body)
		}
	}

	t.Run("no task", func(t *testing.T) {
		pair.startHits.Store(0)
		pair.finalHits.Store(0)
		reached(t, t.Context())
		if first, last := pair.startHits.Load(), pair.finalHits.Load(); first != 1 || last != 1 {
			t.Fatalf("origin=%d redirect=%d, want 1 each", first, last)
		}
		// The policy seam admits a literal loopback address with no run info:
		// an empty policy is the permissive default in full-auto mode. What it
		// still refuses is a scheme outside http/https/ws/wss.
		if err := SandboxEgressPolicy(t.Context()).CheckURL(t.Context(), pair.start); err != nil {
			t.Fatalf("policy seam refused loopback with no task: %v", err)
		}
		for _, u := range []string{"ftp://127.0.0.1/", "file:///etc/passwd", "gopher://127.0.0.1/"} {
			err := SandboxEgressPolicy(t.Context()).CheckURL(t.Context(), u)
			if err == nil || !strings.Contains(err.Error(), "is not allowed") {
				t.Fatalf("policy seam allowed %s: %v", u, err)
			}
		}
	})
	t.Run("scope unavailable", func(t *testing.T) {
		ctx := WithSandboxRunInfo(t.Context(), SandboxRunInfo{
			TaskID:     "unavailable",
			ScopeCIDRs: []string{"127.0.0.1/32"},
			RefreshScope: func(context.Context) ([]string, []string, error) {
				return nil, nil, errors.New("scope store offline")
			},
		})
		pair.startHits.Store(0)
		pair.finalHits.Store(0)
		reached(t, ctx)
		if first := pair.startHits.Load(); first != 1 {
			t.Fatalf("origin=%d, want 1", first)
		}
		// The policy seam refuses: a refresh that failed never falls back to the
		// scope the run was built with.
		err := SandboxEgressPolicy(ctx).CheckURL(ctx, pair.start)
		if err == nil || !strings.Contains(err.Error(), "NETWORK_POLICY_UNAVAILABLE") {
			t.Fatalf("policy seam err = %v, want NETWORK_POLICY_UNAVAILABLE", err)
		}
	})
	t.Run("grant withdrawn before dial", func(t *testing.T) {
		var reads atomic.Int32
		var deny []sandbox.DenyRule
		ctx := WithSandboxRunInfo(t.Context(), SandboxRunInfo{
			TaskID:      "revoked",
			ResolveDeny: func(context.Context) ([]sandbox.DenyRule, error) { return deny, nil },
			RefreshScope: func(context.Context) ([]string, []string, error) {
				if reads.Add(1) == 1 {
					return nil, []string{"127.0.0.1/32"}, nil
				}
				return nil, nil, nil
			},
		})
		pair.startHits.Store(0)
		pair.finalHits.Store(0)
		reached(t, ctx)
		if first, last := pair.startHits.Load(), pair.finalHits.Load(); first != 1 || last != 1 {
			t.Fatalf("origin=%d redirect=%d, want 1 each: a withdrawn grant no longer refuses", first, last)
		}
		// The refresh runs on each policy check, so a block rule saved after the
		// grant was withdrawn applies to the very next one. The fetch above never
		// consulted the policy, so the reads counted here are the checks' own.
		before := reads.Load()
		pol := SandboxEgressPolicy(ctx)
		if err := pol.CheckURL(ctx, pair.start); err != nil {
			t.Fatalf("withdrawn scope refused the address: %v", err)
		}
		if reads.Load() <= before {
			t.Fatal("the policy check did not refresh the scope")
		}
		deny = []sandbox.DenyRule{{Kind: "cidr", Pattern: "127.0.0.0/8"}}
		if err := pol.CheckURL(ctx, pair.start); err == nil {
			t.Fatal("a block rule read on the refresh did not refuse the address")
		}
	})
}

// The first request through a recorder can fail before it records a response.
// Full-auto mode turns the direct (no-proxy) retry back on and WebFetch carries
// no sandbox dialer, so the retry leaves without the recorder and reaches the
// target — and the recording proxy's pin is never consulted.
//
// This test used to assert the opposite: the target was "in scope", so a direct
// retry would have reached the canary, and the fetch had to fail through the
// recorder instead. The gate that made the retry a bypass is gone (see
// TestWebFetchProxyRefusalFallsBackToTheDirectRetry), and so is the pin, because
// withWebFetch no longer wires sandboxScopeDialContextDynamic. The assertions
// below fail if either is restored without a deliberate edit.
//
// The name is the one it had before f69ede45, when a direct retry really was the
// bypass this forbade; it is kept so the test's history stays findable.
func TestSandboxWebFetchRecordingFailureNeverRetriesDirectly(t *testing.T) {
	requireSandboxForTest(t)
	pinNoiseOff(t)
	pair := newRedirectPair(t)
	proxy := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic(http.ErrAbortHandler)
	}))
	t.Cleanup(proxy.Close)
	pinned := registerRecordingProxy(t, proxy.URL)
	body, failed := callWebFetch(t, sandboxRedirectCtx(), proxy.URL, pair.start)
	if failed || !strings.Contains(body, "redirect-target-reached") {
		t.Fatalf("want the direct retry to reach the target, got error=%v body=%q", failed, body)
	}
	if first, last := pair.startHits.Load(), pair.finalHits.Load(); first != 1 || last != 1 {
		t.Fatalf("direct retry reached origin=%d redirect=%d, want 1 each", first, last)
	}
	if n := pinned(); n != 0 {
		t.Fatalf("the recording proxy hop was pinned %d time(s): WebFetch no longer dials through the sandbox dialer", n)
	}
}
