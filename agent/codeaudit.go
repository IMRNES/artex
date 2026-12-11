package agent

// codeaudit.go — source-code audit mode (per task, ported from CodeScan-Artex's idea of closing
//   down the tool surface): FORANG is a penetration-testing platform, so it cannot delete
//   network/execution tools globally the way a pure audit platform would; instead a task is marked
//   through tasks.audit_mode and the worker/planner filters the toolset against a denylist when
//   assembling it — in an audit task the agent has only local file tools (Read/Grep/Glob/LS/Write/
//   Edit) plus platform registration tools (report_finding/insert_assets/record_fact/kb_search and
//   the like), every conclusion is backed by source evidence, and nothing touches the network or
//   executes.
//
//   The decision point is a package-level resolver (injected at server startup, reading
//   tasks.audit_mode); worker.Execute looks it up once per taskID and caches it in the ToolSet.

import (
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// auditDeniedTools is the denylist for audit tasks (lowercase; a * suffix matches by prefix).
// The set difference against the penetration tool surface is exactly what an audit task loses:
// command execution, network egress, traffic, webshell/C2/scanning/emulator/frida/self-update and
// evidence screenshots (an audit does not attack a target).
var auditDeniedTools = []string{
	// SDK: command execution / network egress / subagents (which would bring those capabilities back recursively)
	"bash", "shell", "shell_session", "sleep", "monitor",
	"webfetch", "websearch", "web_search", "fetch", "curl", "wget",
	"task", "taskoutput", "taskstop", "tasklist",
	// Platform penetration tools
	"mcp__*",
	"traffic_*",
	"repeater_*", "web_screenshot",
	"webshell_gen", "webshell_exec", "webshell_privesc", "webshell_plugin", "auto_escalate", "fingerprint",
	"port_scan", "dir_scan",
	"c2_*",
	"droid_*", "frida_*",
	// Custom executable capabilities and MCP management
	"command", "script",
	"create_custom_tool", "update_custom_tool", "create_mcp", "update_mcp", "test_custom_tool",
	// Native recon and scanner ingestion tools
	"ingest_bbot", "ingest_scan_output", "record_scan_skip",
	"dns_lookup", "tls_inspect", "waf_detect",
}

// auditModeResolver is injected by the server: taskID → whether it is an audit task.
var auditModeResolver func(taskID int64) bool

// SetAuditModeResolver is injected at server startup (mirroring the SetTargetProxy pattern).
func SetAuditModeResolver(f func(taskID int64) bool) { auditModeResolver = f }

// taskIsAudit decides whether a task is in audit mode (a missing resolver means no).
func taskIsAudit(taskID int64) bool {
	if auditModeResolver == nil {
		return false
	}
	return auditModeResolver(taskID)
}

// auditDenied drops a tool as soon as it hits the denylist.
func auditDenied(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" {
		return false
	}
	for _, p := range auditDeniedTools {
		if strings.HasSuffix(p, "*") {
			if strings.HasPrefix(n, strings.TrimSuffix(p, "*")) {
				return true
			}
			continue
		}
		if n == p {
			return true
		}
	}
	return false
}

// FilterAuditTools filters the tool list (called while assembling an audit task).
func FilterAuditTools(tools []actool.CoreTool) []actool.CoreTool {
	out := make([]actool.CoreTool, 0, len(tools))
	for _, t := range tools {
		if auditDenied(t.Name()) {
			continue
		}
		out = append(out, t)
	}
	return out
}

// auditSystemBlock is the block appended to an audit task's system prompt: where the source is and
// the static-audit discipline. sourceRel is the task's source directory relative to the data root
// (tasks/<id>/source); the worker's working directory is tasks/<id>/i<intent>, so the sibling
// relative path ../source is the source root.
func auditSystemBlock(sourceRel string) string {
	b := "\n\n━━ Source-audit mode (this task is a static code audit) ━━\n"
	b += "- The audited source is unpacked at ../source (that is, " + sourceRel + "): LS ../source first to see the structure, then Glob for entry points (**/*Controller.java, **/routes/*.js, **/urls.py, **/*.php and so on), Grep for patterns, Read closely — locate first, then read closely; do not read the whole repository blindly.\n"
	b += "- Static analysis only: send no network requests, execute no commands, do no runtime verification (those tools do not exist in this task). Every conclusion must be backed by source evidence: a vulnerability needs file:line plus a code snippet.\n"
	b += "- Inventory endpoints with insert_assets (type=endpoint): url/method/params/permission (public / registered user / logged-in user / admin / internal / other; judge from, in priority order, auth annotations > interceptors/middleware > route grouping).\n"
	b += "- A defect requires all three data-flow steps: (1) an entry parameter is controllable, (2) the intervening validation really is missing, (3) it reaches a dangerous sink (SQL/command/deserialisation/path/SSRF). \"It uses concatenation\" or \"the dependency version matches a CVE\" alone does not count — record that as a questionable fact.\n"
	b += "- Adversarial self-check: before each suspected vulnerability, try once to disprove it with a different evidence chain (is the parameter really controllable? is the validation really missing? is the path really reachable?) and only then call report_finding.\n"
	b += "- Read-only discipline: modify no file under ../source (Write/Edit are only for your own work products).\n"
	return b
}
