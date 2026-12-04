package db

import (
	"sync"
	"time"
)

// ActionDestinationLink connects a stable tool-call ActionID to an observed
// network destination. Known=false explicitly marks uncertain attribution.
type ActionDestinationLink struct {
	ActionID    string
	TaskID      int64
	ToolName    string
	Destination string
	Source      string // e.g. "mitm", "dns", "unknown"
	Known       bool
	RecordedAt  time.Time
}

// ProvenanceIndex stores in-memory action-to-destination links for fast lookup
// and export.
type ProvenanceIndex struct {
	mu     sync.RWMutex
	byAct  map[string][]ActionDestinationLink
	byDest map[string][]ActionDestinationLink
}

// NewProvenanceIndex creates an empty ProvenanceIndex.
func NewProvenanceIndex() *ProvenanceIndex {
	return &ProvenanceIndex{
		byAct:  make(map[string][]ActionDestinationLink),
		byDest: make(map[string][]ActionDestinationLink),
	}
}

// Link records an action-to-destination link.
func (p *ProvenanceIndex) Link(l ActionDestinationLink) {
	if l.RecordedAt.IsZero() {
		l.RecordedAt = time.Now().UTC()
	}
	if !l.Known && l.Source == "" {
		l.Source = "unknown"
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.byAct[l.ActionID] = append(p.byAct[l.ActionID], l)
	p.byDest[l.Destination] = append(p.byDest[l.Destination], l)
}

// DestinationsForAction returns all links recorded for actionID.
func (p *ProvenanceIndex) DestinationsForAction(actionID string) []ActionDestinationLink {
	p.mu.RLock()
	defer p.mu.RUnlock()
	src := p.byAct[actionID]
	out := make([]ActionDestinationLink, len(src))
	copy(out, src)
	return out
}

// ActionsForDestination returns all links recorded for destination.
func (p *ProvenanceIndex) ActionsForDestination(destination string) []ActionDestinationLink {
	p.mu.RLock()
	defer p.mu.RUnlock()
	src := p.byDest[destination]
	out := make([]ActionDestinationLink, len(src))
	copy(out, src)
	return out
}
