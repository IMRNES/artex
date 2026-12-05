package server

import (
	"context"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// The review loop only ever picks queued / unreviewed rows, so a finding whose
// review reached the terminal failed state is unreachable without an explicit
// requeue. Production had 16 such findings (all "review output could not be
// parsed") with no way back into the queue: RequeueFindingReview existed but no
// route called it. This pins the endpoint that closes that gap.

func TestRequeueFindingReviewEndpoint(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pg.Close() })

	s := &Server{ctx: context.Background(), m: &Manager{pg: pg, tasks: map[string]*Task{}}}
	fid, err := pg.AddFinding(0, 0, "requeue-endpoint", "requeue test", "medium", "summary", "proof", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.DeleteFinding(fid) })

	// Put the row in the terminal failed state the production findings were in.
	s.setFindingReviewFailed(fid, "review output could not be parsed")
	if ids, err := s.PickQueuedFindingReviews(50); err != nil {
		t.Fatal(err)
	} else {
		for _, id := range ids {
			if id == fid {
				t.Fatal("a failed review must not be picked before a requeue")
			}
		}
	}

	w := retestRequest(s.requeueFindingReview, "POST", fid, "")
	if w.Code != 200 {
		t.Fatalf("status = %d body=%s", w.Code, w.Body.String())
	}

	// The row must now be claimable again, which is the whole point: the loop
	// picks it and MarkFindingReviewRunning wins the claim.
	found := false
	ids, err := s.PickQueuedFindingReviews(50)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		if id == fid {
			found = true
		}
	}
	if !found {
		t.Fatal("requeued finding was not picked by the review loop")
	}
	if !s.MarkFindingReviewRunning(fid) {
		t.Fatal("requeued finding could not be claimed")
	}
}

// A missing finding is a 404, not a silent success: an operator retrying a
// deleted finding must see that nothing was queued.
func TestRequeueFindingReviewMissingIs404(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pg.Close() })

	s := &Server{ctx: context.Background(), m: &Manager{pg: pg, tasks: map[string]*Task{}}}
	w := retestRequest(s.requeueFindingReview, "POST", 1<<40, "")
	if w.Code != 404 {
		t.Fatalf("status = %d body=%s, want 404", w.Code, w.Body.String())
	}
}
