package agent

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

func TestWorkflowAuditContracts(t *testing.T) {
	// R2: reporter is treated as a no-exec chat agent (no Bash/file tools/WebFetch).
	if !isNoExecChatAgent("reporter") || !isNoExecChatAgent("auto") || isNoExecChatAgent("pentest") {
		t.Fatal("isNoExecChatAgent mismatch")
	}
	if len(chatBaseTools("reporter", t.TempDir())) != 0 {
		t.Fatal("reporter must not receive default execution tools")
	}

	// R3 & R8: PlannerTools has lease_status + threat model/notes, no wait_for_lease;
	// get_threat_model and list_notes are read-only.
	ts := NewToolSet(nil, "")
	pSet := toolNameSet(ts.PlannerTools())
	if !pSet["lease_status"] || pSet["wait_for_lease"] {
		t.Fatalf("unexpected planner lease tools: lease_status=%v wait_for_lease=%v", pSet["lease_status"], pSet["wait_for_lease"])
	}
	for _, name := range []string{"save_threat_model", "get_threat_model", "create_note", "list_notes"} {
		if !pSet[name] {
			t.Errorf("PlannerTools missing %s", name)
		}
	}
	wSet := toolNameSet(ts.WorkerTools())
	for _, name := range []string{"get_threat_model", "create_note", "list_notes"} {
		if !wSet[name] {
			t.Errorf("WorkerTools missing %s", name)
		}
	}
	for _, tl := range ts.PlannerTools() {
		if (tl.Name() == "get_threat_model" || tl.Name() == "list_notes") && !tl.IsReadOnly(nil) {
			t.Errorf("%s must be read-only", tl.Name())
		}
	}

	// R5: auto must not be seeded with report_finding; ReporterDefaultPrompt mentions bind_finding_traffic.
	for _, sd := range BuiltinToolSeeds() {
		if sd.Key == "report_finding" && slices.Contains(sd.Agents, "auto") {
			t.Fatalf("report_finding must not be seeded to auto: %v", sd.Agents)
		}
	}
	if !strings.Contains(ReporterDefaultPrompt, "bind_finding_traffic") {
		t.Fatal("ReporterDefaultPrompt must instruct bind_finding_traffic")
	}

	// R8: wrapToolsWithMentor wraps Bash/record_fact (and fails open on error) while leaving LS untouched.
	bashTool := dummyTool("Bash")
	lsTool := dummyTool("LS")
	wrapped := wrapToolsWithMentor([]actool.CoreTool{bashTool, lsTool}, func(_ context.Context, toolName, _ string) (string, error) {
		if toolName == "Bash" {
			return `{"holds":"ok","gaps":"none","verify_next":"done"}`, nil
		}
		return "", errors.New("boom")
	})
	res, err := wrapped[0].Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil || !strings.Contains(res.Flatten(), "enhanced_response_format") {
		t.Fatalf("expected mentor-wrapped result for Bash, got err=%v res=%s", err, res.Flatten())
	}
	lsRes, err := wrapped[1].Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil || strings.Contains(lsRes.Flatten(), "enhanced_response_format") {
		t.Fatalf("expected LS unwrapped, got err=%v res=%s", err, lsRes.Flatten())
	}

	// R9: renderWorkerGraphOverview must not contain "Digressing is good".
	ov := renderWorkerGraphOverview(map[string]any{"task": map[string]any{"goal": "test"}}, newDataEnvelope())
	if strings.Contains(ov, "Digressing is good") {
		t.Fatal("renderWorkerGraphOverview still contains conflicting 'Digressing is good' instruction")
	}

	// R19: list_task_credentials must be read-only.
	if !ts.listTaskCredentials().IsReadOnly(nil) {
		t.Fatal("list_task_credentials must be read-only")
	}

	// R18: MainAgentTools must include kill_work and exclude report_finding.
	mSet := toolNameSet(ts.MainAgentTools())
	if !mSet["kill_work"] {
		t.Fatal("MainAgentTools missing kill_work")
	}
	if mSet["report_finding"] {
		t.Fatal("MainAgentTools must not include report_finding")
	}
}
