package agent

// tools_repeater.go — the agent-side tools for the toolbox Repeater: raw packet sending and
// timestamped forensic screenshots. They share the repeater package core with the platform's
// "Toolbox" Repeater page; screenshots (request | response | Beijing-time forensic panel) land in
// <working directory>/evidence/repeater/, and the path can be bound straight into report_finding's
// evidence or a report.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Autumn-27/artex/repeater"
	actool "github.com/Autumn-27/norma/tool"
)

// repeaterSend sends a raw packet and returns the response (no screenshot) — for debugging and verification.
func (t *ToolSet) repeaterSend() actool.CoreTool {
	return concurrentWriteTool("repeater_send",
		"Send a raw HTTP packet (written straight to TCP, replayed faithfully) and return the status line/response headers/response body. Same core as the toolbox Repeater page. raw is the complete raw packet; \\n line breaks are automatically expanded to \\r\\n.",
		obj(map[string]any{
			"raw":             str("the complete raw request packet (request line + headers [+ body])"),
			"force_https":     map[string]any{"type": "boolean", "description": "force https (default false)"},
			"follow_redirect": map[string]any{"type": "boolean", "description": "follow 3xx redirects (default true, at most 5 hops)"},
			"max_body_kb":     intp("response truncation limit in KB (default 1024)"),
			"timeout":         intp("timeout in seconds (default 30)"),
		}, "raw"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if SandboxRequired() {
				return actool.Errorf("repeater_send is disabled on the panel in ARTEX_SANDBOX=required mode (Daytona/Docker/Kubernetes); run curl or python3 inside the task sandbox via Bash"), nil
			}
			var a struct {
				Raw            string `json:"raw"`
				ForceHTTPS     bool   `json:"force_https"`
				FollowRedirect *bool  `json:"follow_redirect"`
				MaxBodyKB      int    `json:"max_body_kb"`
				Timeout        int    `json:"timeout"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("failed to parse arguments: " + err.Error()), nil
			}
			if strings.TrimSpace(a.Raw) == "" {
				return actool.Errorf("raw is required"), nil
			}
			opt := repeater.DefaultOptions()
			opt.ForceHTTPS = a.ForceHTTPS
			if a.FollowRedirect != nil {
				opt.FollowRedirect = *a.FollowRedirect
			}
			if a.MaxBodyKB > 0 {
				opt.MaxBodyKB = a.MaxBodyKB
			}
			if a.Timeout > 0 {
				opt.TimeoutSec = a.Timeout
			}
			res, err := repeater.Send(a.Raw, opt)
			if err != nil {
				return actool.Errorf("send failed: " + err.Error()), nil
			}
			f := res.Final
			var sb strings.Builder
			fmt.Fprintf(&sb, "%s://%s:%d\n%s（%d ms）\n\n%s", res.Scheme, res.Host, res.Port, f.StatusLine, f.ElapsedMS, f.Headers)
			if f.Body != "" {
				fmt.Fprintf(&sb, "\n\n%s", vulnPreview(f.Body, 4000))
			}
			if len(res.Hops) > 1 {
				fmt.Fprintf(&sb, "\n\n(followed %d redirects)", len(res.Hops))
			}
			if f.Err != "" {
				fmt.Fprintf(&sb, "\n\n[error] %s", f.Err)
			}
			return actool.Text(sb.String()), nil
		})
}

// repeaterCapture sends a packet and captures a timestamped forensic page (request | response |
// Beijing-time panel), writing a PNG into evidence/repeater/. For report evidence: the path can be
// cited directly in report_finding evidence or a Word report.
func (t *ToolSet) repeaterCapture() actool.CoreTool {
	return concurrentWriteTool("repeater_capture",
		"Report-evidence screenshot: send a raw HTTP packet and capture a timestamped forensic page (request | response | Beijing-time forensic panel), saving a PNG under evidence/repeater/. Use it when the operator asks for a screenshot or a vulnerability report needs an illustration; for probing/debugging use repeater_send or Bash curl. raw is the complete raw packet (\\n is expanded to \\r\\n). note is required (state what the screenshot proves; it is shown on the forensic panel).",
		obj(map[string]any{
			"raw":         str("the complete raw request packet"),
			"note":        str("what this screenshot proves (shown on the forensic panel and in the audit)"),
			"force_https": map[string]any{"type": "boolean", "description": "force https (default false)"},
			"max_body_kb": intp("response truncation limit in KB (default 1024)"),
		}, "raw", "note"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if SandboxRequired() {
				return actool.Errorf("repeater_capture is disabled on the panel in ARTEX_SANDBOX=required mode (Daytona/Docker/Kubernetes); run curl or python3 inside the task sandbox via Bash"), nil
			}
			var a struct {
				Raw        string `json:"raw"`
				Note       string `json:"note"`
				ForceHTTPS bool   `json:"force_https"`
				MaxBodyKB  int    `json:"max_body_kb"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("failed to parse arguments: " + err.Error()), nil
			}
			if strings.TrimSpace(a.Raw) == "" {
				return actool.Errorf("raw is required: the complete raw request packet"), nil
			}
			if strings.TrimSpace(a.Note) == "" {
				return actool.Errorf("note must not be empty: state what this screenshot proves"), nil
			}
			dir, err := t.needDroidDir()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			opt := repeater.DefaultOptions()
			opt.ForceHTTPS = a.ForceHTTPS
			if a.MaxBodyKB > 0 {
				opt.MaxBodyKB = a.MaxBodyKB
			}
			res, err := repeater.Send(a.Raw, opt)
			if err != nil {
				return actool.Errorf("send failed: " + err.Error()), nil
			}
			sent := res.Final.RequestSent
			resp := res.Final.StatusLine
			if res.Final.Headers != "" {
				resp += "\r\n" + res.Final.Headers
			}
			if res.Final.Body != "" {
				resp += "\r\n\r\n" + res.Final.Body
			}
			if res.Final.Err != "" {
				resp += "\n\n[send/read error] " + res.Final.Err
			}
			target := fmt.Sprintf("%s://%s:%d", res.Scheme, res.Host, res.Port)
			stamp := time.Now().Format("0102-150405")
			outDir := filepath.Join(dir, "evidence", "repeater")
			htmlPath := filepath.Join(outDir, "capture-"+stamp+".html")
			pngPath := filepath.Join(outDir, "capture-"+stamp+".png")
			html := repeater.RenderEvidenceHTML(repeater.EvidenceInput{
				RawSent:  sent,
				Response: resp,
				Target:   target,
				Note:     a.Note,
				Capture:  time.Now(),
			})
			if err := os.MkdirAll(outDir, 0o755); err != nil {
				return actool.Errorf("failed to create the directory: " + err.Error()), nil
			}
			if err := os.WriteFile(htmlPath, []byte(html), 0o644); err != nil {
				return actool.Errorf("failed to write the forensic page: " + err.Error()), nil
			}
			size, err := repeater.CaptureScreenshot(htmlPath, pngPath, 1600, 1000)
			if err != nil {
				return actool.Errorf("screenshot failed: " + err.Error()), nil
			}
			return actool.Text(fmt.Sprintf(
				"✅ Evidence screenshot: %s (%d KB)\nPurpose: %s\nResult: %s (%d ms)\nReference it in report_finding evidence with {\"kind\":\"screenshot\",\"path\":\"%s\"}.",
				pngPath, size/1024, a.Note, res.Final.StatusLine, res.Final.ElapsedMS, pngPath)), nil
		})
}

func (t *ToolSet) repeaterTools() []actool.CoreTool {
	return []actool.CoreTool{t.repeaterSend(), t.repeaterCapture()}
}
