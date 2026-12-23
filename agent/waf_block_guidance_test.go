package agent

import (
	"encoding/json"
	"strings"
	"testing"
)

// The WAF-block rule is code-owned and reaches every executor and planner
// system prompt, so a DB prompt override cannot drop it.
func TestWAFBlockGuidanceInCodeOwnedPrompts(t *testing.T) {
	worker, _ := workerSystemParts("", "", t.TempDir(), t.TempDir(), "")
	audit, _ := workerSystemPartsAudit(t.TempDir(), t.TempDir(), "")
	planner := plannerSystem("goal", t.TempDir(), t.TempDir(), "")
	chat := chatSystem("pentest", t.TempDir(), t.TempDir())
	for name, p := range map[string]string{
		"worker":  worker,
		"audit":   audit,
		"planner": planner,
		"chat":    chat,
	} {
		if !strings.Contains(p, "WAF / CDN block pages are a negative result, not a blocker") {
			t.Errorf("%s prompt is missing the WAF-block guidance", name)
		}
		if !strings.Contains(p, "403_cloudflare") {
			t.Errorf("%s prompt does not name close_reason=403_cloudflare", name)
		}
	}
}

// report_finding refuses a Cloudflare block page as evidence: the payload was
// intercepted by the WAF, so it is a negative result, not a vulnerability.
func TestReportFindingRefusesCloudflareBlockPage(t *testing.T) {
	for _, evidence := range []string{
		"HTTP/1.1 403 Forbidden\nServer: cloudflare\nCf-Mitigated: challenge\n\n<title>Attention Required! | Cloudflare</title> ... Cloudflare Ray ID: 8d1f2c3a4b5e6f70 \u2022 error 1020",
		"HTTP/1.1 403 Forbidden\n\nSorry, you have been blocked\nYou are unable to access fkom.uniku.ac.id",
	} {
		ts := NewToolSet(nil, "")
		in, _ := json.Marshal(map[string]string{
			"vulnclass": "SQLI",
			"severity":  "high",
			"summary":   "time-based blind SQLi via username",
			"evidence":  evidence,
		})
		res, err := ts.addFinding().Call(t.Context(), in, nil)
		if err != nil {
			t.Fatalf("report_finding returned a transport error: %v", err)
		}
		if !res.IsError {
			t.Fatalf("report_finding accepted a WAF block page as evidence: %s", res.Flatten())
		}
		got := res.Flatten()
		if !strings.Contains(got, "WAF/CDN block page") || !strings.Contains(got, "403_cloudflare") {
			t.Fatalf("refusal does not explain the WAF rule: %s", got)
		}
	}
}

// A normal finding is not caught by the WAF gate.
func TestReportFindingWithCDNHeaderIsNotRefused(t *testing.T) {
	ts := NewToolSet(nil, "")
	in, _ := json.Marshal(map[string]string{
		"vulnclass": "SQLI",
		"severity":  "high",
		"summary":   "time-based blind SQLi via username",
		"evidence":  "HTTP/1.1 200 OK\nServer: cloudflare\ncf-ray: 8d1f2c3a4b5e6f70-SIN\n\n5000ms delay on SLEEP(5)",
	})
	res, err := ts.addFinding().Call(t.Context(), in, nil)
	if err != nil {
		t.Fatalf("report_finding returned a transport error: %v", err)
	}
	// Without a task context this call is refused — but for the context guard,
	// not for the WAF gate.
	if !strings.Contains(res.Flatten(), "requires a task context") {
		t.Fatalf("a normal CDN-header finding was refused for the wrong reason: %s", res.Flatten())
	}
}
