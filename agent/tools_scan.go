package agent

// tools_scan.go — reconnaissance scanning tools (wired to the toolbox scan engine,
// same platform API pattern as the fingerprint tool):
//   port_scan  port scanning (native concurrent TCP dial; top100 / custom ports / ranges / CIDR)
//   dir_scan   directory scanning (built-in sensitive-path wordlist combined with knowledge-base paths; hits feed back into the wordlist)
// Both follow "POST to start a job -> poll scan_jobs to a terminal state"; each result is automatically
// written into the exploration graph as an action node (recordAction), the same audit trail as webshell/C2 actions.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

// platformAPIBase returns the loopback base address of the platform API.
//
// It prefers FORANG_API_BASE, injected by the main program from -addr (see
// cmd/artex/main.go). Without that, a deployment that moves the port — or keeps
// the service on loopback behind a proxy — loses the whole toolbox:
// port_scan / dir_scan / fingerprint all fail with "connection refused".
func platformAPIBase() string {
	if b := strings.TrimSpace(os.Getenv("FORANG_API_BASE")); b != "" {
		return strings.TrimRight(b, "/")
	}
	return "http://127.0.0.1:8787"
}

// platformCall calls the platform toolbox API (loopback, FORANG_TOKEN auth)
// and returns the raw JSON of the data section. Same convention as fingerprintTool.
func platformCall(ctx context.Context, method, path string, body any) (json.RawMessage, error) {
	token := os.Getenv("FORANG_TOKEN")
	if token == "" {
		return nil, fmt.Errorf("platform token not set (FORANG_TOKEN)")
	}
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rdr = strings.NewReader(string(raw))
	}
	req, err := http.NewRequestWithContext(ctx, method, platformAPIBase()+path, rdr)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(b))
	}
	var out struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return out.Data, nil
}

// pollScanJob polls a scan job to a terminal state (done/failed) every 2s, bounded by ctx and waitSec.
// Returns the job detail data (status/params/findings).
func pollScanJob(ctx context.Context, detailPath string, waitSec int) (json.RawMessage, string, error) {
	if waitSec <= 0 {
		waitSec = 120
	}
	if waitSec > 600 {
		waitSec = 600
	}
	deadline := time.Now().Add(time.Duration(waitSec) * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return nil, "", ctx.Err()
		case <-time.After(2 * time.Second):
		}
		data, err := platformCall(ctx, http.MethodGet, detailPath, nil)
		if err != nil {
			continue // polling jitter is not fatal
		}
		var d struct {
			Status string `json:"status"`
		}
		if json.Unmarshal(data, &d) == nil && (d.Status == "done" || d.Status == "failed") {
			return data, d.Status, nil
		}
	}
	return nil, "timeout", nil
}

// portScanTool port_scan: start a port scan and wait for the result.
func (t *ToolSet) portScanTool() actool.CoreTool {
	return concurrentWriteTool("port_scan",
		"Port scanning (toolbox scan engine, native concurrent TCP dial). targets accepts comma-separated hosts / a.b.c.d-e ranges / CIDR (up to /20); ports accepts top100 (default) / a comma list / a range such as 8000-8100. Blocks until the result is ready (120s by default) and returns the open-port list. For authorized testing only.",
		obj(map[string]any{
			"targets":     str("Targets: comma-separated hosts / a.b.c.d-e / CIDR (e.g. 192.168.1.10 or 192.168.1.1-254 or 10.0.0.0/24)"),
			"ports":       str("Optional: top100 (default) / 80,443,8080 / 8000-8100"),
			"timeout_sec": intp("Optional: scan timeout in seconds, default 600"),
			"wait_sec":    intp("Optional: seconds to wait for the result, default 120 (on timeout the job keeps running and can be checked again later)"),
		}, "targets"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if SandboxRequired() {
				return actool.Errorf("port_scan is disabled on the panel in ARTEX_SANDBOX=required mode (Daytona/Docker/Kubernetes); run scans inside the task sandbox via Bash"), nil
			}
			var a struct {
				Targets    string `json:"targets"`
				Ports      string `json:"ports"`
				TimeoutSec int    `json:"timeout_sec"`
				WaitSec    int    `json:"wait_sec"`
			}
			if err := json.Unmarshal(in, &a); err != nil || strings.TrimSpace(a.Targets) == "" {
				return actool.Errorf("targets is required"), nil
			}
			start, err := platformCall(ctx, http.MethodPost, "/api/tools/portscan", map[string]any{
				"targets": a.Targets, "ports": a.Ports, "timeout_sec": a.TimeoutSec,
			})
			if err != nil {
				t.recordAction("port_scan", "port scan failed to start", map[string]any{
					"target": a.Targets, "result": "fail", "error": truncateStr(err.Error(), 200),
				})
				return actool.Errorf("scan failed to start: " + err.Error()), nil
			}
			var st struct {
				JobID int64 `json:"job_id"`
				Hosts int   `json:"hosts"`
				Ports int   `json:"ports"`
			}
			_ = json.Unmarshal(start, &st)
			if st.JobID == 0 {
				return actool.Errorf("server did not return job_id"), nil
			}
			detail, status, err := pollScanJob(ctx, "/api/tools/portscan/"+strconv.FormatInt(st.JobID, 10), a.WaitSec)
			if err != nil {
				return actool.Errorf("polling failed: " + err.Error()), nil
			}
			if status == "timeout" {
				t.recordAction("port_scan", fmt.Sprintf("port scan in progress (%d hosts x %d ports, job #%d)", st.Hosts, st.Ports, st.JobID), map[string]any{
					"target": a.Targets, "job_id": st.JobID, "result": "pending",
				})
				return actool.Text(fmt.Sprintf("⏳ scan still running (job #%d, %d hosts). Check again later with repeater_send or by re-running.", st.JobID, st.Hosts)), nil
			}
			var d struct {
				Status   string `json:"status"`
				Findings struct {
					Hosts []struct {
						Host  string `json:"host"`
						Ports []int  `json:"ports"`
					} `json:"hosts"`
					Scanned   int `json:"scanned"`
					Total     int `json:"total"`
					OpenTotal int `json:"open_total"`
				} `json:"findings"`
			}
			_ = json.Unmarshal(detail, &d)
			if status != "done" {
				t.recordAction("port_scan", "port scan failed/interrupted", map[string]any{
					"target": a.Targets, "job_id": st.JobID, "result": "fail",
				})
				return actool.Text(fmt.Sprintf("❌ scan job %s (job #%d)", status, st.JobID)), nil
			}
			// Record the action in the graph + build the summary
			openSum := strings.Builder{}
			for i, h := range d.Findings.Hosts {
				if i >= 10 {
					fmt.Fprintf(&openSum, "…%d hosts have open ports in total", len(d.Findings.Hosts))
					break
				}
				ps := make([]string, len(h.Ports))
				for j, p := range h.Ports {
					ps[j] = strconv.Itoa(p)
				}
				fmt.Fprintf(&openSum, "%s: %s\n", h.Host, strings.Join(ps, ","))
			}
			t.recordAction("port_scan", fmt.Sprintf("port scan %s: %d/%d hosts, %d open ports", truncateStr(a.Targets, 40), d.Findings.Scanned, d.Findings.Total, d.Findings.OpenTotal), map[string]any{
				"target": a.Targets, "job_id": st.JobID, "result": "ok",
				"open_total": d.Findings.OpenTotal, "hosts_hit": len(d.Findings.Hosts),
			})
			var b strings.Builder
			fmt.Fprintf(&b, "✅ port scan complete (%d/%d hosts, %d open ports)\n", d.Findings.Scanned, d.Findings.Total, d.Findings.OpenTotal)
			b.WriteString(strings.TrimRight(openSum.String(), "\n"))
			return actool.Text(b.String()), nil
		})
}

// dirScanTool dir_scan: directory/path scanning.
func (t *ToolSet) dirScanTool() actool.CoreTool {
	return concurrentWriteTool("dir_scan",
		"Directory and sensitive-path scanning (toolbox scan engine; a built-in ~180-entry sensitive-path wordlist combined with knowledge-base paths, with every hit fed back into the wordlist). Anything other than 404 counts as a hit; 301/302 are flagged as redirects. Blocks until the result is ready. For authorized testing only.",
		obj(map[string]any{
			"base_url":   str("Target base URL (http://target:port)"),
			"wordlist":   str("Optional: custom wordlist (one entry per line); defaults to the built-in list plus knowledge-base entries"),
			"extensions": str("Optional: extra extensions, comma-separated (e.g. php,jsp,html)"),
			"wait_sec":   intp("Optional: seconds to wait for the result, default 120"),
		}, "base_url"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if SandboxRequired() {
				return actool.Errorf("dir_scan is disabled on the panel in ARTEX_SANDBOX=required mode (Daytona/Docker/Kubernetes); run scans inside the task sandbox via Bash"), nil
			}
			var a struct {
				BaseURL    string `json:"base_url"`
				Wordlist   string `json:"wordlist"`
				Extensions string `json:"extensions"`
				WaitSec    int    `json:"wait_sec"`
			}
			if err := json.Unmarshal(in, &a); err != nil || strings.TrimSpace(a.BaseURL) == "" {
				return actool.Errorf("base_url is required"), nil
			}
			start, err := platformCall(ctx, http.MethodPost, "/api/tools/dirscan", map[string]any{
				"base_url": a.BaseURL, "wordlist": a.Wordlist, "extensions": a.Extensions,
			})
			if err != nil {
				t.recordAction("dir_scan", "directory scan failed to start", map[string]any{
					"target": a.BaseURL, "result": "fail", "error": truncateStr(err.Error(), 200),
				})
				return actool.Errorf("scan failed to start: " + err.Error()), nil
			}
			var st struct {
				JobID int64 `json:"job_id"`
				Paths int   `json:"paths"`
			}
			_ = json.Unmarshal(start, &st)
			if st.JobID == 0 {
				return actool.Errorf("server did not return job_id"), nil
			}
			detail, status, err := pollScanJob(ctx, "/api/tools/dirscan/"+strconv.FormatInt(st.JobID, 10), a.WaitSec)
			if err != nil {
				return actool.Errorf("polling failed: " + err.Error()), nil
			}
			if status == "timeout" {
				t.recordAction("dir_scan", fmt.Sprintf("directory scan in progress (%d paths, job #%d)", st.Paths, st.JobID), map[string]any{
					"target": a.BaseURL, "job_id": st.JobID, "result": "pending",
				})
				return actool.Text(fmt.Sprintf("⏳ scan still running (job #%d, %d paths).", st.JobID, st.Paths)), nil
			}
			var d struct {
				Status   string `json:"status"`
				Findings struct {
					Hits []struct {
						Path   string `json:"path"`
						Status int    `json:"status"`
						Size   int64  `json:"size"`
						Where  string `json:"where"`
					} `json:"hits"`
					Scanned int `json:"scanned"`
					Total   int `json:"total"`
				} `json:"findings"`
			}
			_ = json.Unmarshal(detail, &d)
			if status != "done" {
				t.recordAction("dir_scan", "directory scan failed/interrupted", map[string]any{
					"target": a.BaseURL, "job_id": st.JobID, "result": "fail",
				})
				return actool.Text(fmt.Sprintf("❌ scan job %s (job #%d)", status, st.JobID)), nil
			}
			// Summary: high-value hits (200/301/302/401/403) first
			var b strings.Builder
			hits := d.Findings.Hits
			fmt.Fprintf(&b, "✅ directory scan complete (%d/%d paths, %d hits)\n", d.Findings.Scanned, d.Findings.Total, len(hits))
			for i, h := range hits {
				if i >= 30 {
					fmt.Fprintf(&b, "…%d hits in total\n", len(hits))
					break
				}
				line := fmt.Sprintf("  [%d] /%s", h.Status, h.Path)
				if h.Where != "" {
					line += " → " + truncateStr(h.Where, 60)
				}
				b.WriteString(line + "\n")
			}
			t.recordAction("dir_scan", fmt.Sprintf("directory scan %s: %d paths hit", truncateStr(a.BaseURL, 40), len(hits)), map[string]any{
				"target": a.BaseURL, "job_id": st.JobID, "result": "ok",
				"hits": len(hits), "scanned": d.Findings.Scanned,
			})
			return actool.Text(strings.TrimRight(b.String(), "\n")), nil
		})
}

// targetProxyResolver resolves the egress proxy for a target URL (injected by the server's test-network
// egress, netexit; nil = always direct, for unit tests / standalone runs). Shared by all ToolSets.
var targetProxyResolver func(targetURL string) string

// SetTargetProxy is injected by the server at startup (package-level, mirroring SetEscalateHooks).
func SetTargetProxy(f func(targetURL string) string) { targetProxyResolver = f }

// egressProxyFor resolves the egress proxy a target should use; returns "" for direct/unconfigured.
func (t *ToolSet) egressProxyFor(targetURL string) string {
	if targetProxyResolver == nil {
		return ""
	}
	return targetProxyResolver(targetURL)
}

// scanTools exports the scanning toolset.
func (t *ToolSet) scanTools() []actool.CoreTool {
	return []actool.CoreTool{t.portScanTool(), t.dirScanTool()}
}
