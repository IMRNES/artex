package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// ingest_scan_output (PG): an nmap file writes its assets through insert_assets
// and its facts through record_fact; a second ingestion of the same file keeps
// the counters, adds no asset row and no fact; a path leaving the working
// directory through a symlink is refused.
func TestIngestScanOutputPG(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("ingest_scan_output", "scan-ingest.example.com", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	const assetsWhere = `ip IN ('198.51.100.77','2001:db8::77') OR domain IN ('198.51.100.77','2001:db8::77','example.com') OR domain LIKE '%scan-ingest.example.com' OR url LIKE '%198.51.100.77%' OR url LIKE '%2001:db8::77%'`
	t.Cleanup(func() {
		_ = d.DeleteTask(task.ID)
		_, _ = d.Exec(`DELETE FROM assets WHERE ` + assetsWhere)
	})
	store := d.Exploration(task.ExplorationID)
	tsx := NewToolSet(store, "worker-1")
	tsx.SetTaskID(task.ID)
	tsx.SetAssetStore(d.Assets(), d.Companies())

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "scan.xml"), []byte(nmapFixture), 0o600); err != nil {
		t.Fatal(err)
	}
	tool := tsx.ingestScanOutput()
	// The intent the scan ran under, so the receipt is attributable to it.
	intentID := addGuardNode(t, store, db.KindIntent, map[string]any{"title": "baseline port scan"}, "open")
	call := func(path string) (map[string]any, actool.Result) {
		t.Helper()
		in, _ := json.Marshal(map[string]any{"format": "nmap-xml", "path": path, "intent_id": intentID})
		res, err := tool.Call(context.Background(), in, &actool.ToolContext{WorkingDir: dir})
		if err != nil {
			t.Fatal(err)
		}
		var out map[string]any
		_ = json.Unmarshal([]byte(res.Flatten()), &out)
		return out, res
	}
	count := func(q string) int {
		t.Helper()
		var n int
		if err := d.QueryRow(q).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	facts := func() int {
		all, err := store.ListByKind(db.KindFact, 500)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, f := range all {
			if f.Origin == "worker-1" {
				n++
			}
		}
		return n
	}

	first, res := call("scan.xml")
	if res.IsError || first["facts_written"] != 2.0 || first["assets_written"] != 6.0 || first["fact_errors"] != nil || first["asset_errors"] != nil {
		t.Fatalf("first ingestion: %s", res.Flatten())
	}
	// F1/F6: the ingest leaves a completed receipt naming the scanner, what it
	// produced and the file's hash. Without it "the scan matched nothing" and
	// "no scan ran" are the same state, which is what the audit could not tell
	// apart.
	recs, rerr := d.ListScanReceipts(task.ID, 0)
	if rerr != nil || len(recs) != 1 {
		t.Fatalf("want one scan receipt after the first ingest, got %d (%v)", len(recs), rerr)
	}
	if rec := recs[0]; rec.Status != db.ScanCompleted || rec.Tool != "nmap" || rec.Format != "nmap-xml" {
		t.Fatalf("receipt = %+v, want a completed nmap/nmap-xml receipt", rec)
	}
	if recs[0].OutputSHA256 == "" || recs[0].OutputPath != "scan.xml" {
		t.Fatalf("receipt must record the file and its hash, got path=%q sha=%q", recs[0].OutputPath, recs[0].OutputSHA256)
	}
	if recs[0].Events != 3 || recs[0].FactsWritten != 2 {
		t.Fatalf("receipt counts = events %d facts %d, want 3 events and 2 facts", recs[0].Events, recs[0].FactsWritten)
	}
	if recs[0].IntentID != intentID {
		t.Fatalf("receipt intent = %d, want %d: a run must be attributable to the intent that asked for it", recs[0].IntentID, intentID)
	}
	if n := count(`SELECT count(*) FROM assets WHERE type='ip' AND ip IN ('198.51.100.77','2001:db8::77')`); n != 2 {
		t.Fatalf("%d ip assets, want 2", n)
	}
	if n := count(`SELECT count(*) FROM assets WHERE type='service' AND ((url='http://198.51.100.77' AND port=80) OR (url='https://198.51.100.77' AND port=443) OR (url='https://[2001:db8::77]:8443' AND port=8443))`); n != 3 {
		t.Fatalf("%d http service assets, want 3", n)
	}
	if n := count(`SELECT count(*) FROM assets WHERE url LIKE '%evil%' OR domain LIKE '%evil%' OR domain = 'ptr.example.net'`); n != 0 {
		t.Fatalf("%d assets from target text or a PTR name", n)
	}
	assets, nFacts := count(`SELECT count(*) FROM assets WHERE `+assetsWhere), facts()
	if nFacts != 2 {
		t.Fatalf("%d facts, want 2", nFacts)
	}

	// Re-ingestion: same counters, no new asset row, no new fact.
	again, res := call("scan.xml")
	if res.IsError || again["facts_written"] != 0.0 || again["facts_existing"] != 2.0 {
		t.Fatalf("re-ingestion: %s", res.Flatten())
	}
	for _, k := range []string{"hosts", "ports", "urls", "events", "skipped", "assets_written"} {
		if again[k] != first[k] {
			t.Fatalf("re-ingestion: %s = %v, first run %v", k, again[k], first[k])
		}
	}
	if a, f := count(`SELECT count(*) FROM assets WHERE `+assetsWhere), facts(); a != assets || f != nFacts {
		t.Fatalf("re-ingestion: %d assets and %d facts, first run %d and %d", a, f, assets, nFacts)
	}
	if recs, _ := d.ListScanReceipts(task.ID, 0); len(recs) != 2 {
		t.Fatalf("re-ingestion must leave its own receipt, got %d", len(recs))
	}

	// A symlink in the working directory leading outside it is refused.
	outside := filepath.Join(t.TempDir(), "secret.xml")
	if err := os.WriteFile(outside, []byte(nmapFixture), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "escape.xml")); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"escape.xml", outside, "../secret.xml"} {
		if _, res := call(p); !res.IsError {
			t.Fatalf("%s accepted: %s", p, res.Flatten())
		}
	}
	// A refused path never opened a receipt: the refusal happens before the
	// file is read, so nothing is left in 'running'.
	if sum, _ := d.ScanReceiptsForTask(task.ID); len(sum.Running) != 0 {
		t.Fatalf("a refused path left %d running receipt(s)", len(sum.Running))
	}
}

// ingest_scan_output (PG), JSON formats: nuclei, httpx and ffuf write their
// assets and facts; a second ingestion keeps the counters and adds no asset
// row and no fact.
func TestIngestScanOutputJSONPG(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("ingest_scan_output_json", "scan-ingest.example.com", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	const assetsWhere = `ip IN ('198.51.100.77','2001:db8::77') OR domain IN ('198.51.100.77','2001:db8::77','example.com') OR domain LIKE '%scan-ingest.example.com' OR url LIKE '%scan-ingest.example.com%'`
	t.Cleanup(func() {
		_ = d.DeleteTask(task.ID)
		_, _ = d.Exec(`DELETE FROM assets WHERE ` + assetsWhere)
	})
	store := d.Exploration(task.ExplorationID)
	tsx := NewToolSet(store, "worker-1")
	tsx.SetTaskID(task.ID)
	tsx.SetAssetStore(d.Assets(), d.Companies())
	dir := t.TempDir()
	tool := tsx.ingestScanOutput()
	formats := map[string]string{"nuclei-jsonl": nucleiFixture, "httpx-jsonl": httpxFixture, "ffuf-json": ffufFixture}
	ingest := func(format string) map[string]any {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, format+".out"), []byte(formats[format]), 0o600); err != nil {
			t.Fatal(err)
		}
		in, _ := json.Marshal(map[string]string{"format": format, "path": format + ".out"})
		res, err := tool.Call(context.Background(), in, &actool.ToolContext{WorkingDir: dir})
		var out map[string]any
		if err != nil || res.IsError || json.Unmarshal([]byte(res.Flatten()), &out) != nil ||
			out["asset_errors"] != nil || out["fact_errors"] != nil {
			t.Fatalf("%s: %v %s", format, err, res.Flatten())
		}
		return out
	}
	state := func() (assets, facts int) {
		t.Helper()
		if err := d.QueryRow(`SELECT count(*) FROM assets WHERE ` + assetsWhere).Scan(&assets); err != nil {
			t.Fatal(err)
		}
		all, err := store.ListByKind(db.KindFact, 500)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range all {
			if f.Origin == "worker-1" {
				facts++
			}
		}
		return assets, facts
	}

	first := map[string]map[string]any{}
	for format := range formats {
		if first[format] = ingest(format); first[format]["facts_written"] != 2.0 || first[format]["assets_written"] != 2.0 {
			t.Fatalf("%s first ingestion: %v", format, first[format])
		}
	}
	assets, facts := state()
	if facts != 6 || assets == 0 {
		t.Fatalf("%d assets and %d facts after the first ingestion, want some assets and 6 facts", assets, facts)
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM assets WHERE url LIKE '%evil%' OR domain LIKE '%evil%'`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("%d assets from target text (%v)", n, err)
	}
	for format := range formats {
		out := ingest(format)
		if out["facts_written"] != 0.0 || out["facts_existing"] != 2.0 {
			t.Fatalf("%s re-ingestion: %v", format, out)
		}
		for _, k := range []string{"hosts", "urls", "events", "skipped", "oversized_lines", "assets_written"} {
			if out[k] != first[format][k] {
				t.Fatalf("%s re-ingestion: %s = %v, first run %v", format, k, out[k], first[format][k])
			}
		}
	}
	if a, f := state(); a != assets || f != facts {
		t.Fatalf("re-ingestion: %d assets and %d facts, first run %d and %d", a, f, assets, facts)
	}
}

// ingest_scan_output (PG), credentials in URLs: no asset row and no fact keeps
// them, and the same URL with different credentials is one asset row and one
// fact.
func TestIngestScanOutputUserinfoPG(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("ingest_scan_output_userinfo", "scan-ingest.example.com", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	const assetsWhere = `ip IN ('198.51.100.77','2001:db8::77') OR domain IN ('198.51.100.77','2001:db8::77','example.com') OR domain LIKE '%scan-ingest.example.com' OR url LIKE '%scan-ingest.example.com%'`
	t.Cleanup(func() {
		_ = d.DeleteTask(task.ID)
		_, _ = d.Exec(`DELETE FROM assets WHERE ` + assetsWhere)
	})
	store := d.Exploration(task.ExplorationID)
	tsx := NewToolSet(store, "worker-1")
	tsx.SetTaskID(task.ID)
	tsx.SetAssetStore(d.Assets(), d.Companies())
	dir := t.TempDir()
	tool := tsx.ingestScanOutput()
	ingest := func(format, content string) map[string]any {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, "scan.out"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		in, _ := json.Marshal(map[string]string{"format": format, "path": "scan.out"})
		res, err := tool.Call(context.Background(), in, &actool.ToolContext{WorkingDir: dir})
		var out map[string]any
		if err != nil || res.IsError || json.Unmarshal([]byte(res.Flatten()), &out) != nil ||
			out["asset_errors"] != nil || out["fact_errors"] != nil {
			t.Fatalf("%s: %v %s", format, err, res.Flatten())
		}
		return out
	}
	count := func(q string) int {
		t.Helper()
		var n int
		if err := d.QueryRow(q).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	out := ingest("httpx-jsonl", httpxUserinfoDedupFixture)
	if out["events"] != 2.0 || out["urls"] != 1.0 || out["facts_written"] != 1.0 || out["facts_existing"] != 1.0 {
		t.Fatalf("same URL, different credentials: %v", out)
	}
	const appURL = `SELECT count(*) FROM assets WHERE type='service' AND url='https://scan-ingest.example.com/app?id=7'`
	if n := count(appURL); n != 1 {
		t.Fatalf("%d asset rows for the normalised URL, want 1", n)
	}
	ingest("httpx-jsonl", httpxUserinfoFixture)
	ingest("ffuf-json", ffufUserinfoFixture)
	ingest("nuclei-jsonl", nucleiUserinfoFixture)
	if n := count(appURL); n != 1 {
		t.Fatalf("%d asset rows for the normalised URL after httpx and ffuf, want 1", n)
	}
	if n := count(`SELECT count(*) FROM assets a WHERE (` + assetsWhere + `) AND row_to_json(a)::text ~ 's3cr3t|scanuser|alice|bob'`); n != 0 {
		t.Fatalf("%d asset rows keep credentials", n)
	}
	facts, err := store.ListByKind(db.KindFact, 500)
	if err != nil {
		t.Fatal(err)
	}
	if len(facts) == 0 {
		t.Fatal("no facts written")
	}
	for _, f := range facts {
		if hasScanCreds(string(f.Payload)) {
			t.Fatalf("fact keeps credentials: %s", f.Payload)
		}
	}
}
