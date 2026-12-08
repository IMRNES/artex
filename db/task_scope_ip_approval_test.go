package db

import (
	"fmt"
	"testing"
	"time"
)

// TestOperatorApprovalPromotesAutoIPRow pins the two halves of the scope-approval
// banner bug: an address discovered by insert_assets is stored as kind='ip' with a
// host prefix, and only a BARE address promotes that row. A value carrying the
// prefix is stored as kind='cidr' instead — a second row beside the original, which
// stays unapproved — because AddOperatorScope derives the kind from the value and
// uq_task_scope_v2 keys on kind.
//
// The banner therefore has to send a bare address for an 'ip' row, and to treat
// 'ip' and 'cidr' as one grant when deciding what is still pending; otherwise an
// address the operator approved keeps asking for approval forever.
func TestOperatorApprovalPromotesAutoIPRow(t *testing.T) {
	d, assets, _ := testSetup(t)
	t.Cleanup(func() { d.Close() })

	task, err := d.CreateTask("ip approval", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(task.ID)) })

	stamp := time.Now().UnixNano()
	addr := fmt.Sprintf("198.51.%d.%d", (stamp/256)%256, stamp%256)

	// insert_assets auto-scope: coverage-only, kind='ip', net carries the host prefix.
	if err := assets.AddAutoScope(task.ID, "ip", "", "", addr); err != nil {
		t.Fatalf("AddAutoScope ip %s: %v", addr, err)
	}
	before, err := assets.ListTaskScope(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	var autoRow TaskScope
	found := false
	for _, r := range before {
		if r.Kind == "ip" && r.Net == addr+"/32" {
			autoRow, found = r, true
		}
	}
	if !found {
		t.Fatalf("AddAutoScope did not store an ip row with net %q/32: %+v", addr, before)
	}
	if autoRow.ApprovedByOperator {
		t.Fatalf("auto scope row must be coverage-only: %+v", autoRow)
	}

	// A bare address (what the banner sends for an 'ip' row) promotes that row in place.
	// addScopeInternal does not read the id back, so the row is verified in the table.
	ts, err := assets.AddOperatorScope(task.ID, "ip", addr, "operator approved from banner")
	if err != nil {
		t.Fatalf("AddOperatorScope ip %s: %v", addr, err)
	}
	if !ts.ApprovedByOperator {
		t.Fatalf("operator approval did not mark the row approved: %+v", ts)
	}

	after, err := assets.ListTaskScope(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	var ipRows, cidrRows int
	var promotedID int64
	for _, r := range after {
		switch r.Kind {
		case "ip":
			if r.Net == addr+"/32" {
				ipRows++
				promotedID = r.ID
				if !r.ApprovedByOperator {
					t.Fatalf("promoted ip row is still unapproved: %+v", r)
				}
			}
		case "cidr":
			if r.Net == addr+"/32" {
				cidrRows++
			}
		}
	}
	if ipRows != 1 || cidrRows != 0 {
		t.Fatalf("promoting a bare address left ip=%d cidr=%d rows for %s, want ip=1 cidr=0", ipRows, cidrRows, addr)
	}
	if promotedID != autoRow.ID {
		t.Fatalf("promotion produced row %d, want the existing auto row %d promoted in place", promotedID, autoRow.ID)
	}

	// Sending the prefix back is what wrote the duplicate: it lands as kind='cidr'
	// beside the untouched ip row. This is the shape the banner used to produce.
	other := fmt.Sprintf("203.0.%d.%d", (stamp/256)%256, stamp%256)
	if err := assets.AddAutoScope(task.ID, "ip", "", "", other); err != nil {
		t.Fatalf("AddAutoScope ip %s: %v", other, err)
	}
	if _, err := assets.AddOperatorScope(task.ID, "ip", other+"/32", "prefix form"); err != nil {
		t.Fatalf("AddOperatorScope ip %s/32: %v", other, err)
	}
	rows, err := assets.ListTaskScope(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	var keptIPUnapproved, cidrApproved bool
	for _, r := range rows {
		if r.Kind == "ip" && r.Net == other+"/32" && !r.ApprovedByOperator {
			keptIPUnapproved = true
		}
		if r.Kind == "cidr" && r.Net == other+"/32" && r.ApprovedByOperator {
			cidrApproved = true
		}
	}
	if !keptIPUnapproved || !cidrApproved {
		t.Fatalf("prefix form should leave the ip row unapproved and add an approved cidr row; got ip_unapproved=%v cidr_approved=%v",
			keptIPUnapproved, cidrApproved)
	}
}
