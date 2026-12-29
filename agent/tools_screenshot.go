package agent

// tools_screenshot.go — the web_screenshot tool: captures a target page with the host's headless
// Chromium and writes it into the working directory for report_finding to cite with
// kind=screenshot. It also accepts a local HTML file path (the file:// protocol) to capture an
// offline report page.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

func (t *ToolSet) screenshotTool() actool.CoreTool {
	return concurrentWriteTool("web_screenshot",
		"Capture a screenshot of a target web page (headless Chromium; supports the http/https/file protocols). The PNG lands in the working directory under evidence/screenshots/ and its path is returned — cite that path with kind=screenshot in report_finding's evidence list to attach the screenshot to the vulnerability report.",
		obj(map[string]any{
			"url":       str("target URL (http://… / https://… / file://…)"),
			"width":     intp("optional, viewport width, default 1280"),
			"height":    intp("optional, viewport height, default 720"),
			"wait_ms":   intp("optional, milliseconds to wait after load (so JS finishes rendering), default 3000"),
			"full_page": str("optional, true=capture the whole page (may be very long); by default only the viewport"),
		}, "url"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if SandboxRequired() {
				if SandboxContextMissing(ctx) {
					return actool.Errorf("web_screenshot needs a task sandbox in ARTEX_SANDBOX=required mode, but this conversation has no sandbox context (no local fallback). Run it as a task."), nil
				}
			}
			var a struct {
				URL      string   `json:"url"`
				Width    int      `json:"width"`
				Height   int      `json:"height"`
				WaitMs   int      `json:"wait_ms"`
				FullPage string   `json:"full_page"`
				Cookies  []string `json:"cookie"`
				Headers  []string `json:"header"`
				JS       string   `json:"js"`
			}
			if err := json.Unmarshal(in, &a); err != nil || strings.TrimSpace(a.URL) == "" {
				return actool.Errorf("url is required"), nil
			}
			dir, err := t.needDroidDir()
			if err != nil && SandboxRequired() {
				if info, ierr := CurrentSandboxRunInfo(ctx); ierr == nil && strings.TrimSpace(info.TaskDir) != "" {
					dir, err = info.TaskDir, nil
				}
			}
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			rawURL := strings.TrimSpace(a.URL)
			if strings.HasPrefix(rawURL, "file://") {
				filePath := strings.TrimPrefix(rawURL, "file://")
				f, ferr := openScanOutput(dir, filePath)
				if ferr != nil {
					return actool.Errorf("file:// URL must stay inside the task workspace: " + ferr.Error()), nil
				}
				_ = f.Close()
			} else if !strings.HasPrefix(rawURL, "http://") && !strings.HasPrefix(rawURL, "https://") {
				return actool.Errorf("url must use http://, https://, or a workspace-confined file://"), nil
			}
			if a.Width <= 0 {
				a.Width = 1280
			}
			if a.Height <= 0 {
				a.Height = 720
			}
			if a.WaitMs <= 0 {
				a.WaitMs = 3000
			}

			outDir := filepath.Join(dir, "evidence", "screenshots")
			if err := os.MkdirAll(outDir, 0o755); err != nil {
				return actool.Errorf("failed to create the directory: " + err.Error()), nil
			}
			name := fmt.Sprintf("shot-%s.png", time.Now().Format("0102-150405"))
			outPath := filepath.Join(outDir, name)

			if SandboxRequired() {
				info, ierr := CurrentSandboxRunInfo(ctx)
				if ierr != nil {
					return actool.Errorf("web_screenshot: " + ierr.Error()), nil
				}
				relOut, rerr := filepath.Rel(info.TaskDir, outPath)
				if rerr != nil || strings.HasPrefix(relOut, "..") {
					return actool.Errorf("web_screenshot: output path must stay inside the task workspace"), nil
				}
				relOut = filepath.ToSlash(relOut)
				if len(a.Cookies) > 0 || len(a.Headers) > 0 || strings.TrimSpace(a.JS) != "" {
					helperDir := filepath.Join(info.TaskDir, "tools")
					_ = os.MkdirAll(helperDir, 0o755)
					helper := filepath.Join(helperDir, "webshot.py")
					if err := os.WriteFile(helper, []byte(webshotScript), 0o644); err != nil {
						return actool.Errorf("failed to release the helper script: " + err.Error()), nil
					}
					relHelper := "tools/webshot.py"
					pargs := []string{"python3", relHelper, "--url", a.URL, "--out", relOut,
						"--width", strconv.Itoa(a.Width), "--height", strconv.Itoa(a.Height),
						"--wait", strconv.Itoa(a.WaitMs)}
					if a.FullPage == "true" {
						pargs = append(pargs, "--full")
					}
					for _, c := range a.Cookies {
						pargs = append(pargs, "--cookie", c)
					}
					for _, h := range a.Headers {
						pargs = append(pargs, "--header", h)
					}
					if strings.TrimSpace(a.JS) != "" {
						pargs = append(pargs, "--js", a.JS)
					}
					resp, serr := ExecInSandbox(ctx, pargs, "", a.WaitMs+60000, nil)
					if serr != nil {
						return actool.Errorf("the Playwright screenshot failed inside the sandbox: " + serr.Error()), nil
					}
					if resp.ExitCode != 0 {
						return actool.Errorf("the Playwright screenshot failed inside the sandbox: " + strings.TrimSpace(resp.Stderr+resp.Stdout)), nil
					}
				} else {
					height := a.Height
					if a.FullPage == "true" {
						height = 10000
					}
					script := `set -eu
CHROME=""
for bin in chromium chromium-browser google-chrome; do
  if command -v "$bin" >/dev/null 2>&1; then CHROME="$bin"; break; fi
done
if [ -z "$CHROME" ]; then
  echo "headless chromium is not installed in the task sandbox image; use the sandboxed shared browser MCP" >&2
  exit 127
fi
exec "$CHROME" --headless --disable-gpu --no-sandbox --hide-scrollbars --window-size="$1,$2" --virtual-time-budget="$3" --screenshot="$4" "$5"`
					argv := []string{"bash", "-c", script, "_",
						strconv.Itoa(a.Width), strconv.Itoa(height),
						strconv.Itoa(a.WaitMs), relOut, a.URL}
					resp, serr := ExecInSandbox(ctx, argv, "", a.WaitMs+60000, nil)
					if serr != nil {
						return actool.Errorf("screenshot failed inside the sandbox: " + serr.Error()), nil
					}
					if resp.ExitCode != 0 {
						return actool.Errorf(fmt.Sprintf("screenshot failed inside the sandbox: %s", vulnPreview(strings.TrimSpace(resp.Stderr+resp.Stdout), 300))), nil
					}
				}
				st, serr := os.Stat(outPath)
				if serr != nil || st.Size() < 1000 {
					return actool.Errorf("the screenshot artefact is invalid (missing or under 1KB)"), nil
				}
				return actool.Text(fmt.Sprintf("✅ Screenshot saved: %s (%d KB)\nReference it in report_finding evidence with {\"kind\":\"screenshot\",\"path\":\"%s\"}.", outPath, st.Size()/1024, outPath)), nil
			}
			// With a logged-in session or injected JS, render through Playwright (the chromium CLI cannot set custom request headers)
			if len(a.Cookies) > 0 || len(a.Headers) > 0 || strings.TrimSpace(a.JS) != "" {
				helper := filepath.Join(dir, "tools", "webshot.py")
				if err := os.WriteFile(helper, []byte(webshotScript), 0o644); err != nil {
					return actool.Errorf("failed to release the helper script: " + err.Error()), nil
				}
				var pargs []string
				pargs = append(pargs, "--url", a.URL, "--out", outPath,
					"--width", strconv.Itoa(a.Width), "--height", strconv.Itoa(a.Height),
					"--wait", strconv.Itoa(a.WaitMs))
				if a.FullPage == "true" {
					pargs = append(pargs, "--full")
				}
				for _, c := range a.Cookies {
					pargs = append(pargs, "--cookie", c)
				}
				for _, h := range a.Headers {
					pargs = append(pargs, "--header", h)
				}
				if strings.TrimSpace(a.JS) != "" {
					pargs = append(pargs, "--js", a.JS)
				}
				cmd := exec.CommandContext(ctx, "python3", append([]string{helper}, pargs...)...)
				var pout strings.Builder
				cmd.Stdout, cmd.Stderr = &pout, &pout
				if err := cmd.Run(); err != nil {
					return actool.Errorf("the Playwright screenshot failed: " + err.Error() + "; " + strings.TrimSpace(pout.String())), nil
				}
				st, serr := os.Stat(outPath)
				if serr != nil || st.Size() < 1000 {
					return actool.Errorf("the screenshot artefact is invalid (missing or under 1KB)"), nil
				}
				return actool.Text("Screenshot saved (with the logged-in session): " + outPath + ". Bind it to the vulnerability with bind_finding_evidence and the report appendix and Word document embed it automatically."), nil
			}
			args := []string{
				"--headless", "--disable-gpu", "--no-sandbox",
				"--hide-scrollbars",
				fmt.Sprintf("--window-size=%d,%d", a.Width, a.Height),
				fmt.Sprintf("--virtual-time-budget=%d", a.WaitMs),
				fmt.Sprintf("--screenshot=%s", outPath),
			}
			if a.FullPage == "true" {
				// Headless Chromium full page: emulate it with an oversized height
				args = append(args, fmt.Sprintf("--window-size=%d,%d", a.Width, 10000))
			}
			args = append(args, a.URL)

			cmd := exec.CommandContext(ctx, "chromium", args...)
			var out strings.Builder
			cmd.Stdout, cmd.Stderr = &out, &out
			if err := cmd.Run(); err != nil {
				return actool.Errorf(fmt.Sprintf("screenshot failed: %v\n%s", err, vulnPreview(out.String(), 300))), nil
			}
			st, serr := os.Stat(outPath)
			if serr != nil || st.Size() < 1000 {
				return actool.Errorf("the screenshot artefact is invalid (missing or under 1KB)"), nil
			}
			return actool.Text(fmt.Sprintf("✅ Screenshot saved: %s (%d KB)\nReference it in report_finding evidence with {\"kind\":\"screenshot\",\"path\":\"%s\"}.", outPath, st.Size()/1024, outPath)), nil
		})
}
