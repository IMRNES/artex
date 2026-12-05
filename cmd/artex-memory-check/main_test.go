package main

import (
	"testing"
	"time"

	"github.com/Autumn-27/artex/memclient"
)

// The bank has no retention of its own and ARTEX never deletes a document when a
// task goes away, so this tool is the only thing between a working bank and an
// unbounded one. The rules are easy to get backwards: deleting the newest rows
// would keep the stale memories and drop the fresh ones.
func TestPruneVictimsDeletesOldestPastTheCount(t *testing.T) {
	// 10 documents, newest-first, keep 7: the three oldest go, oldest first.
	page := docs(10)
	victims := pruneVictims(page, 0, 7, time.Time{})
	want := []string{"doc-9", "doc-8", "doc-7"}
	if got := ids(victims); len(got) != 3 || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] {
		t.Fatalf("victims = %v, want %v", got, want)
	}
}

// The page is a window into the bank, not the whole bank: a row's position must
// be offset+index, or a prune that pages would delete rows it means to keep.
func TestPruneVictimsRespectsThePageOffset(t *testing.T) {
	// 250 documents, keep 200. The last page starts at 150, so positions 150..249
	// are in view and the ones at >= 200 are the 50 oldest: the last 50 rows.
	page := docs(100)
	victims := pruneVictims(page, 150, 200, time.Time{})
	if len(victims) != 50 {
		t.Fatalf("got %d victims, want 50 (positions 200..249)", len(victims))
	}
	if victims[0].ID != "doc-99" {
		t.Fatalf("first victim = %s, want the oldest in the bank (doc-99)", victims[0].ID)
	}
	// Position 150..199 must survive: they are inside the keep window.
	for _, v := range victims {
		for _, keep := range page[:50] {
			if v.ID == keep.ID {
				t.Fatalf("deleted %s, which sits inside the keep window", v.ID)
			}
		}
	}
}

// A bank under the cap keeps everything: the count rule must not nibble.
func TestPruneVictimsKeepsEverythingUnderTheCap(t *testing.T) {
	if v := pruneVictims(docs(5), 0, 10, time.Time{}); len(v) != 0 {
		t.Fatalf("deleted %v from a bank under the cap", ids(v))
	}
}

// Age is independent of count: an old document goes even in a small bank.
func TestPruneVictimsDeletesByAge(t *testing.T) {
	cutoff := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	page := []memclient.DocumentSummary{
		{ID: "fresh", CreatedAt: "2026-12-04T10:00:00Z"},
		{ID: "stale", CreatedAt: "2026-11-01T10:00:00Z"},
	}
	victims := pruneVictims(page, 0, 0, cutoff)
	if len(victims) != 1 || victims[0].ID != "stale" {
		t.Fatalf("victims = %v, want the stale one", ids(victims))
	}
}

// An unparseable timestamp is not evidence of age: deleting on a parse error
// would quietly eat documents the bank labelled oddly.
func TestPruneVictimsKeepsUnparseableTimestamps(t *testing.T) {
	cutoff := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	page := []memclient.DocumentSummary{{ID: "weird", CreatedAt: ""}}
	if v := pruneVictims(page, 0, 0, cutoff); len(v) != 0 {
		t.Fatalf("deleted a document with no timestamp: %v", ids(v))
	}
}

// docs builds a newest-first page of n documents: doc-0 is the newest, one hour
// apart, all recent enough that only the count rule can fire.
func docs(n int) []memclient.DocumentSummary {
	out := make([]memclient.DocumentSummary, n)
	for i := range out {
		out[i] = memclient.DocumentSummary{
			ID:        "doc-" + itoa(i),
			CreatedAt: time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC).Add(-time.Duration(i) * time.Hour).Format(time.RFC3339),
		}
	}
	return out
}

func ids(items []memclient.DocumentSummary) []string {
	out := make([]string, len(items))
	for i, d := range items {
		out[i] = d.ID
	}
	return out
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for i > 0 {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
	}
	return string(b)
}
