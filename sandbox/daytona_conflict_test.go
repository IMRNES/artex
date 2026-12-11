package sandbox

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestDaytonaStopAndDeleteRetryOn409AndIgnore404(t *testing.T) {
	origBackoff := daytonaConflictBackoff
	daytonaConflictBackoff = func(int) time.Duration { return time.Millisecond }
	t.Cleanup(func() { daytonaConflictBackoff = origBackoff })
	var stopCalls atomic.Int32
	var delCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/sandbox/sb-1/stop":
			if stopCalls.Add(1) <= 2 {
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte(`{"message":"Sandbox state change in progress"}`))
				return
			}
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodDelete && r.URL.Path == "/sandbox/sb-1":
			if delCalls.Add(1) == 1 {
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte(`{"message":"Sandbox state change in progress"}`))
				return
			}
			w.WriteHeader(http.StatusNotFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	b := &DaytonaBackend{
		cfg: DaytonaConfig{APIURL: srv.URL, APIKey: "k"},
		hc:  srv.Client(),
	}
	if err := b.stopSandbox(context.Background(), "sb-1"); err != nil {
		t.Fatalf("stopSandbox failed after 409s: %v", err)
	}
	if stopCalls.Load() != 3 {
		t.Fatalf("expected 3 stop calls, got %d", stopCalls.Load())
	}
	if err := b.deleteSandbox(context.Background(), "sb-1"); err != nil {
		t.Fatalf("deleteSandbox failed after 409+404: %v", err)
	}
	if delCalls.Load() != 2 {
		t.Fatalf("expected 2 delete calls, got %d", delCalls.Load())
	}
}
