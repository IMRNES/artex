package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// The endpoint the docs and the changelog promise must exist and answer with the
// same receipts the completion gate reads: a zero-match scan shows as a
// completed receipt with zero counts, a deliberate skip shows with its reason,
// and a scanner nobody ran leaves no row at all.
func TestTaskScanReceiptsEndpointListsWhatRan(t *testing.T) {
	skipWithoutDSN(t)
	s, task, _ := bridgeCommandServer(t)
	tid, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	pg := s.m.PG()

	// A zero-match scan: opened and closed completed with zero counts.
	zeroID, err := pg.StartScanReceipt(db.ScanReceipt{TaskID: tid, Tool: "nuclei", Format: "nuclei-jsonl", Target: "app.example"})
	if err != nil {
		t.Fatal(err)
	}
	if err := pg.FinishScanReceipt(zeroID, db.ScanCompleted, db.ScanReceipt{}); err != nil {
		t.Fatal(err)
	}
	// A deliberate skip, which is a closed receipt with a reason.
	if _, err := pg.RecordSkippedScan(db.ScanReceipt{TaskID: tid, Tool: "nmap", Reason: "RoE forbids port scanning"}); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/tasks/"+task.ID+"/scan-receipts", nil)
	req.SetPathValue("id", task.ID)
	rec := httptest.NewRecorder()
	s.taskScanReceipts(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var resp taskScanReceiptsResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v body=%s", err, rec.Body.String())
	}
	if len(resp.Receipts) != 2 {
		t.Fatalf("got %d receipts, want 2: %s", len(resp.Receipts), rec.Body.String())
	}
	if resp.Completed != 1 || resp.Skipped != 1 || resp.Failed != 0 || resp.Running != 0 {
		t.Fatalf("counts completed=%d skipped=%d failed=%d running=%d, want 1/1/0/0", resp.Completed, resp.Skipped, resp.Failed, resp.Running)
	}
	var sawZeroMatch, sawSkip bool
	for _, r := range resp.Receipts {
		switch r.Tool {
		case "nuclei":
			if r.Status == db.ScanCompleted && r.AssetsWritten == 0 && r.FactsWritten == 0 {
				sawZeroMatch = true
			}
		case "nmap":
			if r.Status == db.ScanSkipped && strings.Contains(r.Reason, "RoE") {
				sawSkip = true
			}
		}
	}
	if !sawZeroMatch || !sawSkip {
		t.Fatalf("zero-match=%v skip=%v: %s", sawZeroMatch, sawSkip, rec.Body.String())
	}
}

// A task with no receipts answers with an empty list, never null: a client can
// iterate it without a nil check, and "nothing ran" is a visible empty answer.
func TestTaskScanReceiptsEndpointEmptyIsAList(t *testing.T) {
	skipWithoutDSN(t)
	s, task, _ := bridgeCommandServer(t)

	req := httptest.NewRequest(http.MethodGet, "/api/tasks/"+task.ID+"/scan-receipts", nil)
	req.SetPathValue("id", task.ID)
	rec := httptest.NewRecorder()
	s.taskScanReceipts(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"receipts":[]`) {
		t.Fatalf("empty receipts must be [], got %s", rec.Body.String())
	}
}

// An unknown task is a 404, not an empty list: a typo must not read as a task
// that simply has not scanned anything.
func TestTaskScanReceiptsEndpointUnknownTask(t *testing.T) {
	s := newEgressTestServer(t.TempDir())
	req := httptest.NewRequest(http.MethodGet, "/api/tasks/999999/scan-receipts", nil)
	req.SetPathValue("id", "999999")
	rec := httptest.NewRecorder()
	s.taskScanReceipts(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status=%d body=%s, want 404", rec.Code, rec.Body.String())
	}
}
