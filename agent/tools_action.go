package agent

// tools_action.go — attack actions enter the graph: when a tool such as webshell / C2 /
// self-update runs, the action is written automatically as a first-class node of the exploration
// graph (db.KindAction) and linked to the intent that produced it
// (intent --yields--> action). The exploration graph thereby grows from a reasoning chain into a
// full reasoning-plus-actions chain: every privilege gained or command executed is traceable.
//
// The agreed payload: {action, summary, target?, op?, result?, cmd?, ...}
//   action  = webshell_gen / webshell_exec / auto_escalate / c2_exec / c2_beacon
//   summary = one line (shown directly on the graph card and the broadcast board)
//   result  = ok / fail (used by the frontend for colouring)

import (
	"github.com/Autumn-27/artex/db"
)

// recordAction writes an attack-action node and links it to the current intent (ownerNode).
// It is skipped silently without an exploration-graph context (conversation mode, or ownerNode
// unset as when the planner calls it), and a recording failure never changes the tool's own
// outcome — writing actions into the graph is side-channel bookkeeping, not part of tool semantics.
func (t *ToolSet) recordAction(action, summary string, extra map[string]any) {
	if t.ts == nil || t.ownerNode <= 0 {
		return
	}
	payload := map[string]any{
		"action":  action,
		"summary": summary,
	}
	for k, v := range extra {
		if v != nil {
			payload[k] = v
		}
	}
	id, err := t.ts.AddNode(db.KindAction, payload, 0, "done", t.worker, nil)
	if err != nil {
		return
	}
	_ = t.ts.Link(t.ownerNode, db.RelYields, id) // intent -> action
	// Cross-task memory: an executed action is worth recalling by meaning
	// ("what did the earlier task try against /admin"), not only by substring.
	result, _ := payload["result"].(string)
	t.memoryRecordAction(action, summary, result)
}
