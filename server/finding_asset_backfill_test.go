package server

import (
	"encoding/json"
	"strconv"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// A finding registered without assets could never be closed by prove_goal: the
// proof check refuses a finding with no linked asset, and no tool could bind one
// afterwards. update_finding_report now takes asset_ids and backfills them.
func TestUpdateFindingReportBackfillsAssetIDs(t *testing.T) {
	pg := openAutoScopePG(t)
	suffix := strconv.FormatInt(time.Now().UnixNano(), 36)

	task, err := pg.CreateTaskWithOptions("backfill-"+suffix, "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })

	as := pg.Assets()
	assetID, err := as.UpsertRootDomain(db.UpsertRootDomainReq{Domain: "backfill-" + suffix + ".test"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = as.DeleteByIDs([]int64{assetID}) })

	fid, err := pg.AddFinding(task.ID, 0, "backfill", "backfill finding", "medium", "summary", "proof", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.DeleteFinding(fid) })

	if _, err := pg.SetFindingAssetIDs(fid, []int64{assetID}); err != nil {
		t.Fatal(err)
	}

	var raw []byte
	if err := pg.QueryRow(`SELECT asset_ids FROM findings WHERE id=$1`, fid).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var got []int64
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != assetID {
		t.Fatalf("finding asset_ids = %v, want [%d]", got, assetID)
	}

	// A missing finding reports 0 rows and no error, so the tool can say "not found".
	if n, err := pg.SetFindingAssetIDs(1<<40, []int64{assetID}); err != nil || n != 0 {
		t.Fatalf("missing finding: n=%d err=%v, want 0/nil", n, err)
	}
}
