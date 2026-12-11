package agent

import (
	"encoding/json"
	"fmt"
	"testing"
)

// addIntentIDs parses either the batch {"ids":[...]} form or the single
// "intent created: N" text form the tool returns.
func addIntentIDs(t *testing.T, flat string) []int64 {
	t.Helper()
	var out struct {
		IDs []int64 `json:"ids"`
	}
	if err := json.Unmarshal([]byte(flat), &out); err == nil && len(out.IDs) > 0 {
		return out.IDs
	}
	var id int64
	if _, err := fmt.Sscanf(flat, "intent created: %d", &id); err == nil && id > 0 {
		return []int64{id}
	}
	t.Fatalf("unrecognized add_intent result: %s", flat)
	return nil
}

// The planner can re-emit an unchanged direction on every heartbeat: quiet-mode
// only skips edge rounds. add_intent must therefore be idempotent for an
// identical direction (same normalized summary, same asset set) while still
// open/running, and must create a new intent once the first one is closed.
func TestAddIntentDeduplicatesOpenDirection(t *testing.T) {
	ts := guardTaskStore(t)
	tsx := NewToolSet(ts, "planner")

	first := `{"summary":"Probe the login endpoint for auth bypass","asset_ids":[]}`
	created := addIntentIDs(t, callGuardTool(t, tsx.addIntent(), first).Flatten())
	if len(created) != 1 {
		t.Fatalf("first add_intent returned %v, want one id", created)
	}

	// Same direction, different punctuation/case: normalized to the same key.
	dup := `{"summary":"  probe the LOGIN endpoint for auth-bypass!  ","asset_ids":[]}`
	again := addIntentIDs(t, callGuardTool(t, tsx.addIntent(), dup).Flatten())
	if len(again) != 1 || again[0] != created[0] {
		t.Fatalf("duplicate direction created a new intent: first=%v second=%v", created, again)
	}

	// A genuinely different direction still creates a new intent.
	distinct := addIntentIDs(t, callGuardTool(t, tsx.addIntent(), `{"summary":"Enumerate S3 buckets referenced by the app config"}`).Flatten())
	if len(distinct) != 1 || distinct[0] == created[0] {
		t.Fatalf("a different direction must get a new id, got %v (first=%v)", distinct, created)
	}

	// Once the first intent is no longer open, the same direction is allowed again.
	if err := ts.SetNodeState(created[0], "done"); err != nil {
		t.Fatal(err)
	}
	reopened := addIntentIDs(t, callGuardTool(t, tsx.addIntent(), first).Flatten())
	if len(reopened) != 1 || reopened[0] == created[0] {
		t.Fatalf("a closed intent must not absorb a new direction: got %v (closed=%v)", reopened, created)
	}
}
