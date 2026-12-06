package agent

// tools_bind_evidence.go — bind_finding_evidence: binds a screenshot (or command output)
// produced by repeater_capture / web_screenshot as formal evidence for a vulnerability (the
// findings table). Both the report appendix and Word image embedding read the finding_evidence
// table — this is the step that puts a screenshot into a report.

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

func (t *ToolSet) bindFindingEvidence() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        "bind_finding_evidence",
		Description: "Bind an evidence file (a screenshot PNG or output text) as formal evidence for a vulnerability. Use it when repeater_capture or web_screenshot has produced a screenshot: first call report_finding to submit the vulnerability and get its finding_id, then call this tool to bind the screenshot to it — bound screenshots are embedded automatically in the vulnerability hub's report (Markdown appendix and Word). kind accepts only screenshot / command / file.",
		Schema: obj(map[string]any{
			"finding_id": idp("the vulnerability ID (the finding_id returned by report_finding)"),
			"kind":       str("evidence kind: screenshot / command / file"),
			"path":       str("file path inside the task workspace (e.g. the PNG path returned by repeater_capture)"),
			"note":       str("evidence note (one line, e.g. \"response from the unauthenticated user-list endpoint\")"),
			"command":    str("optional: the command that produced this evidence"),
			"output":     str("optional: the command or endpoint output text"),
		}, "finding_id", "kind", "path", "note"),
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			var a struct {
				FindingID int64  `json:"finding_id"`
				Kind      string `json:"kind"`
				Path      string `json:"path"`
				Note      string `json:"note"`
				Command   string `json:"command"`
				Output    string `json:"output"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("failed to parse arguments: " + err.Error()), nil
			}
			if a.FindingID <= 0 {
				return actool.Errorf("finding_id is required"), nil
			}
			if a.Kind != "screenshot" && a.Kind != "command" && a.Kind != "file" {
				return actool.Errorf("kind accepts only screenshot/command/file"), nil
			}
			if strings.TrimSpace(a.Note) == "" {
				return actool.Errorf("note is required: state the evidence in one line"), nil
			}
			if strings.TrimSpace(a.Path) != "" {
				root := t.droidDir
				if tc != nil && strings.TrimSpace(tc.WorkingDir) != "" {
					root = tc.WorkingDir
				}
				f, err := openScanOutputInBase(t.workBase, root, a.Path)
				if err != nil {
					return actool.Errorf("evidence path rejected: " + err.Error()), nil
				}
				_ = f.Close()
			} else if a.Kind == "screenshot" || a.Kind == "file" {
				return actool.Errorf("screenshot/file evidence must supply a path"), nil
			}
			if t.findingRecorder == nil {
				return actool.Errorf("evidence storage is unavailable (this agent has no findingRecorder wired up)"), nil
			}
			if err := t.findingRecorder.AppendFindingEvidence(a.FindingID, db.FindingEvidence{
				Kind: a.Kind, Command: a.Command, Output: a.Output, Path: a.Path, Note: a.Note,
			}); err != nil {
				return actool.Errorf("binding failed: " + err.Error()), nil
			}
			return actool.Text("✅ Evidence bound to vulnerability " + itoa64(a.FindingID) +
				" (" + a.Kind + "). The screenshot will appear in the vulnerability hub appendix and the Word report."), nil
		},
	})
}

func itoa64(n int64) string { return strconv.FormatInt(n, 10) }
