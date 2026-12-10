package intercept

import (
	"testing"
	"time"
)

// Full-auto mode: a redirect hop is followed wherever it points, and no
// approval request is opened for it. These tests run against PostgreSQL so the
// absence of a row is observed in the store the gate would have written to.

// A hop to a target no pin covers is followed, the redirect target is reached,
// and no request row is opened — for the hop or for anything else.
func TestRedirectToUnpinnedHostIsFollowed(t *testing.T) {
	d := targetTestDB(t)
	ic, res := pgGate(t, d)
	scope := taskScope(t, d, ic, 5*time.Minute)
	ctx := WithTargetScope(t.Context(), scope)
	final, finalHits, _ := hopServer(t, "")
	start, startHits, _ := hopServer(t, final.URL+"/final")

	resp, err := gatedFetch(ctx, start.URL+"/start")
	if err != nil {
		t.Fatalf("unpinned hop: %v", err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("status %d, want 200 from the redirect target", resp.StatusCode)
	}
	if startHits.Load() != 1 || finalHits.Load() != 1 {
		t.Fatalf("hits start=%d final=%d, want the redirect target reached", startHits.Load(), finalHits.Load())
	}
	if ids := openRows(t, d, scope); len(ids) != 0 || allRows(t, d, scope) != 0 {
		t.Fatalf("open requests = %v (%d rows), want none: the policy makes no decision", ids, allRows(t, d, scope))
	}
	if res.total() != 0 {
		t.Fatalf("%d lookups for IP literals", res.total())
	}
}

// http -> https on the same host is followed too, although port 443 is another
// key than the pinned port 80. Nothing is requested.
func TestRedirectHTTPToHTTPSIsFollowed(t *testing.T) {
	d := targetTestDB(t)
	ic, res := pgGate(t, d)
	res.set("app.example.com", "203.0.113.7")
	scope := taskScope(t, d, ic, time.Minute)
	pinURL(t, d, ic, scope, "http://app.example.com/")
	ctx := WithTargetScope(t.Context(), scope)

	if err := hop(ctx, "http://app.example.com/next", "http://app.example.com/"); err != nil {
		t.Fatalf("hop on the pinned key: %v", err)
	}
	if err := hop(ctx, "https://app.example.com/", "http://app.example.com/"); err != nil {
		t.Fatalf("http -> https: %v, want the hop followed", err)
	}
	if ids := openRows(t, d, scope); len(ids) != 0 {
		t.Fatalf("open requests = %v, want none for port 443", ids)
	}
	if all := allRows(t, d, scope); all != 1 {
		t.Fatalf("%d request rows, want only the one the pin approved", all)
	}
}
