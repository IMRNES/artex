package server

import (
	"context"
	"encoding/json"
	"strconv"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// readReviewRetries returns the finding's review->>'retries' counter.
func readReviewRetries(t *testing.T, pg *db.DB, id int64) int {
	t.Helper()
	var raw string
	if err := pg.QueryRow(`SELECT COALESCE(review->>'retries','0') FROM findings WHERE id=$1`, id).Scan(&raw); err != nil {
		t.Fatalf("read retries: %v", err)
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		t.Fatalf("parse retries %q: %v", raw, err)
	}
	return n
}

// A reviewer LLM/fetch failure used to requeue the finding forever (every 20s),
// starving the review loop. It now dead-letters after maxReviewerRetries, and a
// terminal failure resets the counter so the finding is not stuck there.
func TestReviewerRetryLimitDeadLetters(t *testing.T) {
	pg := openAutoScopePG(t)
	s := &Server{ctx: context.Background(), m: &Manager{pg: pg, tasks: map[string]*Task{}}}
	suffix := strconv.FormatInt(time.Now().UnixNano(), 36)
	fid, err := pg.AddFinding(0, 0, "retry-limit-"+suffix, "retry limit test", "medium", "summary", "proof", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.DeleteFinding(fid) })

	// Below the limit: each call increments and reports not-exceeded, so the
	// caller requeues.
	for i := 1; i <= maxReviewerRetries; i++ {
		if s.reviewRetryExceeded(fid) {
			t.Fatalf("call %d exceeded the limit too early", i)
		}
		if got := readReviewRetries(t, pg, fid); got != i {
			t.Fatalf("after %d calls retries=%d, want %d", i, got, i)
		}
	}
	// The call past the limit reports exceeded, so the caller dead-letters.
	if !s.reviewRetryExceeded(fid) {
		t.Fatalf("call %d must exceed the limit", maxReviewerRetries+1)
	}

	// The terminal failure resets the counter, so a later requeue starts fresh.
	s.setFindingReviewFailed(fid, "reviewer max retries exceeded")
	if got := readReviewRetries(t, pg, fid); got != 0 {
		t.Fatalf("setFindingReviewFailed left retries=%d, want 0", got)
	}
	var state string
	if err := pg.QueryRow(`SELECT COALESCE(review->>'state','') FROM findings WHERE id=$1`, fid).Scan(&state); err != nil {
		t.Fatal(err)
	}
	if state != "failed" {
		t.Fatalf("review state = %q, want failed", state)
	}
}

// An operator requeue is a deliberate retry, so it clears the counter and puts
// the row back in the queue with a full budget. The loop's own requeue keeps the
// counter, or the limit could never be reached.
func TestRequeueResetsReviewRetries(t *testing.T) {
	pg := openAutoScopePG(t)
	s := &Server{ctx: context.Background(), m: &Manager{pg: pg, tasks: map[string]*Task{}}}
	suffix := strconv.FormatInt(time.Now().UnixNano(), 36)
	fid, err := pg.AddFinding(0, 0, "requeue-retry-"+suffix, "requeue retry test", "medium", "summary", "proof", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.DeleteFinding(fid) })

	// Drive the counter past the limit.
	for i := 0; i <= maxReviewerRetries; i++ {
		s.reviewRetryExceeded(fid)
	}
	// The loop's automatic requeue must preserve the counter.
	if err := s.RequeueFindingReview(fid); err != nil {
		t.Fatal(err)
	}
	if got := readReviewRetries(t, pg, fid); got != maxReviewerRetries+1 {
		t.Fatalf("automatic requeue changed retries to %d, want %d", got, maxReviewerRetries+1)
	}
	// The operator requeue gives a fresh budget.
	if err := s.RequeueFindingReviewByOperator(fid); err != nil {
		t.Fatal(err)
	}
	if got := readReviewRetries(t, pg, fid); got != 0 {
		t.Fatalf("operator requeue left retries=%d, want 0", got)
	}
	var raw json.RawMessage
	if err := pg.QueryRow(`SELECT review FROM findings WHERE id=$1`, fid).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var rev map[string]any
	if err := json.Unmarshal(raw, &rev); err != nil {
		t.Fatal(err)
	}
	if rev["state"] != "queued" {
		t.Fatalf("requeue state = %v, want queued", rev["state"])
	}
}
