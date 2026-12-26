package server

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestGCRejectsInvalidTTL(t *testing.T) {
	s := &Server{m: &Manager{pg: &db.DB{}}}
	for _, query := range []string{"ttl=0", "ttl=-5", "ttl=abc", "ttl=1.5"} {
		r := httptest.NewRequest("POST", "/api/gc?"+query, nil)
		w := httptest.NewRecorder()
		s.gc(w, r)
		if w.Code != 400 || !strings.Contains(w.Body.String(), "ttl") {
			t.Fatalf("%s: got %d %s", query, w.Code, w.Body.String())
		}
	}
	r := httptest.NewRequest("POST", "/api/gc", nil)
	w := httptest.NewRecorder()
	(&Server{m: &Manager{}}).gc(w, r)
	if w.Code != 503 {
		t.Fatalf("nil pg: got %d %s", w.Code, w.Body.String())
	}
}

func TestGCCollectsEvidenceAndTraffic(t *testing.T) {
	s, f, request := trafficEvidenceServer(t)
	ctx := context.Background()
	// Bind an exchange, then remove the finding so the snapshot is unreferenced.
	body := []byte("gc server evidence body")
	seedServerEvidenceFlow(t, s, 0, "gc-old", body)
	if _, err := s.evidenceStore().Bind(ctx, f.FindingID, []db.TrafficRef{{TrafficID: "gc-old"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.DeleteFinding(f.FindingID); err != nil {
		t.Fatal(err)
	}
	// Backdate both the snapshot's unreferenced_at and the traffic row so the
	// TTL window selects them.
	if _, err := s.m.pg.Exec(`UPDATE traffic_evidence_snapshots SET unreferenced_at=$1 WHERE source_traffic_id=$2`,
		time.Now().Add(-48*time.Hour), "gc-old"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.traffic.DB().Exec(`UPDATE exchanges SET ts=$1 WHERE id=$2`, time.Now().Add(-48*time.Hour).Unix(), "gc-old"); err != nil {
		t.Fatal(err)
	}
	w := request("POST", "/api/gc?ttl=3600", "")
	if w.Code != 200 {
		t.Fatalf("gc: %d %s", w.Code, w.Body.String())
	}
	var out struct {
		Removed int64 `json:"removed"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || out.Removed < 2 {
		t.Fatalf("removed = %+v (%v), body %s", out, err, w.Body.String())
	}
	if w := request("POST", "/api/gc?ttl=0", ""); w.Code != 400 {
		t.Fatalf("ttl=0: %d %s", w.Code, w.Body.String())
	}
}
