package c2client

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// A missing token must surface as ErrNotConfigured so callers can tell a configuration gap
// from a network failure. Before this contract the two collapsed into one opaque string and
// the UI reported "goc2 unreachable" for a teamserver that had never been configured.
func TestRequestWithoutTokenReportsNotConfigured(t *testing.T) {
	c := New(Config{BaseURL: "http://127.0.0.1:1", Token: ""})

	_, err := c.Request(context.Background(), "GET", "/listeners", nil, nil)
	if err == nil {
		t.Fatal("expected an error when no token is configured")
	}
	if !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("expected ErrNotConfigured, got %v", err)
	}
	// The message has to name the fix, and must not carry the internal audit reference that
	// used to leak into the operator-facing banner.
	if !strings.Contains(err.Error(), "c2_token") {
		t.Errorf("error should point at the c2_token setting, got %q", err.Error())
	}
	if strings.Contains(err.Error(), "self-audit") {
		t.Errorf("error should not leak internal audit references, got %q", err.Error())
	}
}

// A configured token must not trip the guard: the request proceeds to the network layer and
// fails there instead, which is a different (and correctly reported) condition.
func TestRequestWithTokenDoesNotReportNotConfigured(t *testing.T) {
	c := New(Config{BaseURL: "http://127.0.0.1:1", Token: "test-token"})

	_, err := c.Request(context.Background(), "GET", "/listeners", nil, nil)
	if err == nil {
		t.Fatal("expected a transport error against a closed port")
	}
	if errors.Is(err, ErrNotConfigured) {
		t.Fatalf("a configured token must not be reported as not configured: %v", err)
	}
	if !strings.Contains(err.Error(), "unreachable") {
		t.Errorf("expected a transport failure, got %q", err.Error())
	}
}
