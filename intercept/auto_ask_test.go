package intercept

import (
	"context"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestHandleAskAutoResolverAllowAndDeny(t *testing.T) {
	ic := New(nil)
	var emitted []db.Activity
	ctx := WithTaskContext(context.Background(), "42", "worker", func(a db.Activity) {
		emitted = append(emitted, a)
	})

	ic.SetAutoAskResolver(func(_ context.Context, _ Decision, toolName string, _ []byte) (bool, bool, string) {
		if toolName == "Bash" {
			return true, true, "safe read-only probe"
		}
		return true, false, "blocked by policy"
	})

	if !ic.HandleAsk(ctx, 0, Decision{Action: "ask", RuleName: "test-rule"}, "Bash", []byte(`{"command":"ls"}`)) {
		t.Fatal("expected HandleAsk to return true when autoAsk allows")
	}
	if ic.HandleAsk(ctx, 0, Decision{Action: "ask", RuleName: "test-rule"}, "WebFetch", []byte(`{"url":"https://example.com"}`)) {
		t.Fatal("expected HandleAsk to return false when autoAsk denies")
	}
	if len(emitted) != 2 {
		t.Fatalf("expected 2 emitted activities, got %d", len(emitted))
	}
	if emitted[0].Summary != "autonomy guardrail allowed Bash: safe read-only probe" {
		t.Fatalf("unexpected allow summary: %q", emitted[0].Summary)
	}
	if emitted[1].Summary != "autonomy guardrail denied WebFetch: blocked by policy" {
		t.Fatalf("unexpected deny summary: %q", emitted[1].Summary)
	}
}

func TestHandleAskAutoResolverUnhandledFallsThrough(t *testing.T) {
	ic := New(nil)
	called := false
	ic.SetAutoAskResolver(func(_ context.Context, _ Decision, _ string, _ []byte) (bool, bool, string) {
		called = true
		return false, true, ""
	})
	if ic.HandleAsk(context.Background(), 0, Decision{Action: "ask"}, "Bash", []byte(`{"command":"ls"}`)) {
		t.Fatal("expected HandleAsk with nil DB and handled=false to return false")
	}
	if !called {
		t.Fatal("expected autoAsk resolver to be called")
	}
}
