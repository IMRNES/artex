package server

import (
	"log"
	"net/http"
	"strconv"

	"github.com/Autumn-27/artex/db"
)

// taskScanReceiptsResponse is the body of GET /api/tasks/{id}/scan-receipts. It
// is the same record the completion gate reads, so an operator sees what ran
// rather than taking the gate's word for it: a zero-match scan is a completed
// receipt with zero counts, and a scanner nobody ran has no row at all.
type taskScanReceiptsResponse struct {
	Receipts []db.ScanReceipt `json:"receipts"`
	// Counts by status, so a client can show the summary without walking the
	// list.
	Completed int `json:"completed"`
	Skipped   int `json:"skipped"`
	Failed    int `json:"failed"`
	Running   int `json:"running"`
}

// GET /api/tasks/{id}/scan-receipts lists the scanner runs recorded for a task.
func (s *Server) taskScanReceipts(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	tid, err := strconv.ParseInt(id, 10, 64)
	if err != nil || tid <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	if _, ok := s.m.Task(id); !ok {
		writeErr(w, 404, "task not found")
		return
	}
	pg := s.m.PG()
	if pg == nil {
		writeErr(w, 503, "database not enabled")
		return
	}
	recs, err := pg.ListScanReceipts(tid, 0)
	if err != nil {
		// The raw driver error stays in the server log; the browser gets a
		// generic label, as the egress card does for its scope read.
		log.Printf("[task %s] scan receipts read failed: %v", id, err)
		writeErr(w, 500, "scan receipts could not be read; see the server log")
		return
	}
	resp := taskScanReceiptsResponse{Receipts: recs}
	if resp.Receipts == nil {
		resp.Receipts = []db.ScanReceipt{}
	}
	for _, rec := range recs {
		switch rec.Status {
		case db.ScanCompleted:
			resp.Completed++
		case db.ScanSkipped:
			resp.Skipped++
		case db.ScanFailed:
			resp.Failed++
		case db.ScanRunning:
			resp.Running++
		}
	}
	writeJSON(w, 200, resp)
}
