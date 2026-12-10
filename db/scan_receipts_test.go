package db

import (
	"strings"
	"testing"
)

// openReceiptDB opens the package test database; every receipt test needs PG
// because the receipt is a row, and a receipt test that skips is a gate test
// that never ran.
func openReceiptDB(t *testing.T) *DB {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	return d
}

// A receipt must distinguish the four states the audit could not tell apart:
// a scan that ran and matched nothing, a scan that ran and matched, a scan that
// failed, and a scanner that was deliberately skipped. None of them is
// "no row", which is what a scanner nobody ran leaves.
func TestScanReceiptRecordsEveryOutcome(t *testing.T) {
	d := openReceiptDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("receipts", "scan the surface", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	// 1. A zero-match scan: completed, zero assets, zero facts. This is a real
	// answer and the whole reason the receipt exists.
	zeroID, err := d.StartScanReceipt(ScanReceipt{TaskID: task.ID, Tool: "nuclei", Format: "nuclei-jsonl", Target: "https://lab.test"})
	if err != nil {
		t.Fatalf("start zero-match receipt: %v", err)
	}
	if err := d.FinishScanReceipt(zeroID, ScanCompleted, ScanReceipt{OutputPath: "nuclei.jsonl", OutputSHA256: "abc", Events: 0}); err != nil {
		t.Fatalf("finish zero-match receipt: %v", err)
	}

	// 2. A scan that matched.
	hitID, err := d.StartScanReceipt(ScanReceipt{TaskID: task.ID, Tool: "nuclei", Format: "nuclei-jsonl", Target: "https://lab.test"})
	if err != nil {
		t.Fatalf("start hit receipt: %v", err)
	}
	if err := d.FinishScanReceipt(hitID, ScanCompleted, ScanReceipt{Events: 3, FactsWritten: 3, AssetsWritten: 1}); err != nil {
		t.Fatalf("finish hit receipt: %v", err)
	}

	// 3. A failed scan: must carry a reason, and a refusal must leave the
	// receipt open rather than close it with an empty one.
	failID, err := d.StartScanReceipt(ScanReceipt{TaskID: task.ID, Tool: "ffuf"})
	if err != nil {
		t.Fatalf("start failed receipt: %v", err)
	}
	if err := d.FinishScanReceipt(failID, ScanFailed, ScanReceipt{}); err == nil {
		t.Fatal("a failed receipt with no reason must be refused")
	}
	if err := d.FinishScanReceipt(failID, ScanFailed, ScanReceipt{Reason: "output could not be parsed"}); err != nil {
		t.Fatalf("finish failed receipt with reason: %v", err)
	}
	// An unrecognised status must be refused too: a receipt is one of four
	// states, not free text.
	badID, err := d.StartScanReceipt(ScanReceipt{TaskID: task.ID, Tool: "katana"})
	if err != nil {
		t.Fatalf("start bad-status receipt: %v", err)
	}
	if err := d.FinishScanReceipt(badID, "maybe", ScanReceipt{Reason: "x"}); err == nil {
		t.Fatal("an unknown receipt status must be refused")
	}
	if err := d.FinishScanReceipt(badID, ScanCompleted, ScanReceipt{}); err != nil {
		t.Fatalf("close bad-status receipt: %v", err)
	}

	// 4. A deliberate skip: one call, and it must also carry a reason.
	if _, err := d.RecordSkippedScan(ScanReceipt{TaskID: task.ID, Tool: "nmap", Reason: ""}); err == nil {
		t.Fatal("a skip with no reason must be refused")
	}
	if _, err := d.RecordSkippedScan(ScanReceipt{TaskID: task.ID, Tool: "nmap", Reason: "RoE forbids port scanning"}); err != nil {
		t.Fatalf("record skip: %v", err)
	}

	// 5. An open receipt stays visible as running.
	runID, err := d.StartScanReceipt(ScanReceipt{TaskID: task.ID, Tool: "httpx"})
	if err != nil {
		t.Fatalf("start running receipt: %v", err)
	}
	_ = runID

	sum, err := d.ScanReceiptsForTask(task.ID)
	if err != nil {
		t.Fatalf("summary: %v", err)
	}
	if got := len(sum.Completed); got != 3 {
		t.Fatalf("completed receipts = %d, want 3 (zero-match, match, and the refused-status one)", got)
	}
	if got := len(sum.Failed); got != 1 {
		t.Fatalf("failed receipts = %d, want 1", got)
	}
	if got := len(sum.Skipped); got != 1 {
		t.Fatalf("skipped receipts = %d, want 1", got)
	}
	if got := len(sum.Running); got != 1 {
		t.Fatalf("running receipts = %d, want 1", got)
	}
	if sum.Skipped[0].Reason == "" {
		t.Fatal("a skipped receipt must keep its reason")
	}

	// A second close must be refused rather than overwrite the first answer.
	if err := d.FinishScanReceipt(zeroID, ScanCompleted, ScanReceipt{}); err == nil {
		t.Fatal("closing an already-closed receipt must be refused")
	}
}

// A receipt belongs to one task: another task's receipts must never be read as
// this task's coverage.
func TestScanReceiptsAreScopedToTheirTask(t *testing.T) {
	d := openReceiptDB(t)
	t.Cleanup(func() { _ = d.Close() })
	mine, err := d.CreateTaskWithOptions("mine", "a", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(mine.ID) })
	other, err := d.CreateTaskWithOptions("other", "b", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(other.ID) })

	if _, err := d.RecordSkippedScan(ScanReceipt{TaskID: other.ID, Tool: "nuclei", Reason: "other task's reason"}); err != nil {
		t.Fatal(err)
	}
	sum, err := d.ScanReceiptsForTask(mine.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(sum.Completed)+len(sum.Skipped)+len(sum.Failed)+len(sum.Running) != 0 {
		t.Fatalf("task %d read %d receipts belonging to another task", mine.ID, len(sum.Skipped))
	}
}

// The reason constraint is enforced by the schema too, so a write that bypasses
// FinishScanReceipt's check still cannot store a silent skip.
func TestScanReceiptRejectsEmptyTool(t *testing.T) {
	d := openReceiptDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("notool", "a", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	_, err = d.StartScanReceipt(ScanReceipt{TaskID: task.ID, Tool: "   "})
	if err == nil || !strings.Contains(err.Error(), "tool") {
		t.Fatalf("starting a receipt with a blank tool must fail, got %v", err)
	}
}

// A run's exit status is part of the receipt: a scanner that wrote partial
// output and exited non-zero is not the same answer as one that exited 0, and
// a skip never started a process so it has none.
func TestScanReceiptKeepsTheExitStatus(t *testing.T) {
	d := openReceiptDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("exitcode", "a", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	zero := 0
	id, err := d.StartScanReceipt(ScanReceipt{TaskID: task.ID, Tool: "nuclei"})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.FinishScanReceipt(id, ScanCompleted, ScanReceipt{Events: 1, ExitCode: &zero}); err != nil {
		t.Fatalf("finish with a clean exit: %v", err)
	}

	one := 1
	partial, err := d.StartScanReceipt(ScanReceipt{TaskID: task.ID, Tool: "ffuf"})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.FinishScanReceipt(partial, ScanCompleted, ScanReceipt{Events: 2, ExitCode: &one}); err != nil {
		t.Fatalf("finish with a non-zero exit: %v", err)
	}

	if _, err := d.RecordSkippedScan(ScanReceipt{TaskID: task.ID, Tool: "nmap", Reason: "RoE forbids port scanning"}); err != nil {
		t.Fatalf("record skip: %v", err)
	}

	all, err := d.ListScanReceipts(task.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	byTool := map[string]ScanReceipt{}
	for _, r := range all {
		byTool[r.Tool] = r
	}
	if r := byTool["nuclei"]; r.ExitCode == nil || *r.ExitCode != 0 {
		t.Fatalf("nuclei exit code = %v, want 0", r.ExitCode)
	}
	if r := byTool["ffuf"]; r.ExitCode == nil || *r.ExitCode != 1 {
		t.Fatalf("ffuf exit code = %v, want 1", r.ExitCode)
	}
	if r := byTool["nmap"]; r.ExitCode != nil {
		t.Fatalf("a skip started no process, so it must have no exit code, got %d", *r.ExitCode)
	}
}
