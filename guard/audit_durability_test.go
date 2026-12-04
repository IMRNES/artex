package guard

import (
	"context"
	"errors"
	"testing"
)

type failingSink struct{ err error }

func (f failingSink) Record(context.Context, AuditEntry) error { return f.err }

type okSink struct{ count int }

func (o *okSink) Record(context.Context, AuditEntry) error {
	o.count++
	return nil
}

func TestStrictAuditGate(t *testing.T) {
	ctx := context.Background()
	entry := AuditEntry{Tool: "bash"}

	// Strict + failing sink => blocks and records gap.
	strictGate := &StrictAuditGate{
		Strict: true,
		Sink:   failingSink{err: errors.New("disk full")},
	}
	if err := strictGate.RecordOrBlock(ctx, entry); err == nil {
		t.Fatal("expected strict mode to block on sink failure")
	}
	if gaps := strictGate.Gaps(); len(gaps) != 1 || gaps[0].ToolName != "bash" {
		t.Fatalf("expected 1 coverage gap for bash, got %+v", gaps)
	}

	// Non-strict + failing sink => allows but still records gap.
	lenientGate := &StrictAuditGate{
		Strict: false,
		Sink:   failingSink{err: errors.New("disk full")},
	}
	if err := lenientGate.RecordOrBlock(ctx, entry); err != nil {
		t.Fatalf("expected non-strict mode to allow, got %v", err)
	}
	if len(lenientGate.Gaps()) != 1 {
		t.Fatal("expected coverage gap to be recorded in non-strict mode")
	}

	// Strict + working sink => allows with no gaps.
	ok := &okSink{}
	healthyGate := &StrictAuditGate{Strict: true, Sink: ok}
	if err := healthyGate.RecordOrBlock(ctx, entry); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ok.count != 1 || len(healthyGate.Gaps()) != 0 {
		t.Fatalf("unexpected state: count=%d gaps=%d", ok.count, len(healthyGate.Gaps()))
	}
}
