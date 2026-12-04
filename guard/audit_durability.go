package guard

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

// AuditSink persists audit entries to durable storage.
type AuditSink interface {
	Record(ctx context.Context, entry AuditEntry) error
}

// CoverageGap records a period where audit persistence failed or was unavailable.
type CoverageGap struct {
	At       time.Time
	ToolName string
	Reason   string
}

// StrictAuditGate enforces fail-closed audit durability when Strict is true.
type StrictAuditGate struct {
	mu     sync.Mutex
	Strict bool
	Sink   AuditSink
	gaps   []CoverageGap
}

// RecordOrBlock persists the audit entry. When Strict is true and persistence
// fails (or Sink is nil), it records a CoverageGap and returns an error so the
// caller blocks the action.
func (g *StrictAuditGate) RecordOrBlock(ctx context.Context, entry AuditEntry) error {
	g.mu.Lock()
	strict := g.Strict
	sink := g.Sink
	g.mu.Unlock()

	if sink == nil {
		if strict {
			g.addGap(entry.Tool, "audit sink not configured")
			return errors.New("audit: fail-closed mode active and audit sink is nil")
		}
		return nil
	}

	if err := sink.Record(ctx, entry); err != nil {
		g.addGap(entry.Tool, err.Error())
		if strict {
			return fmt.Errorf("audit: fail-closed block: %w", err)
		}
	}
	return nil
}

func (g *StrictAuditGate) addGap(toolName, reason string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.gaps = append(g.gaps, CoverageGap{
		At:       time.Now().UTC(),
		ToolName: toolName,
		Reason:   reason,
	})
}

// Gaps returns a copy of recorded audit coverage gaps.
func (g *StrictAuditGate) Gaps() []CoverageGap {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]CoverageGap, len(g.gaps))
	copy(out, g.gaps)
	return out
}
