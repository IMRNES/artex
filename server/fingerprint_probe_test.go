package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestFingerprintFromResponseRules pins the shared fingerprint rule set used by
// both the panel fetch (doFingerprint) and the sandbox probe endpoint.
func TestFingerprintFromResponseRules(t *testing.T) {
	hdr := make(map[string][]string)
	hdr["Server"] = []string{"nginx"}
	hdr["X-Powered-By"] = []string{"PHP/8.1"}
	fp := fingerprintFromResponse("https://example.com", hdr, []byte("<html>wp-content nginx</html>"))
	if !strings.Contains(fp.Fingerprint, "WordPress") || !strings.Contains(strings.ToLower(fp.Fingerprint), "nginx") || !strings.Contains(fp.Fingerprint, "PHP") {
		t.Fatalf("fingerprint = %q, want WordPress, Nginx and PHP tags", fp.Fingerprint)
	}
	if fp.Server != "nginx" || fp.XPower != "PHP/8.1" {
		t.Fatalf("headers not carried: %+v", fp)
	}
	unknown := fingerprintFromResponse("https://example.com", nil, []byte("hello"))
	if unknown.Fingerprint != "Unknown" {
		t.Fatalf("empty response fingerprint = %q, want Unknown", unknown.Fingerprint)
	}
}

// TestInferShellURLFromLocationAndBody pins the upload-response inference used
// by the auto_escalate deploy path now that it also runs from the sandbox.
func TestInferShellURLFromLocationAndBody(t *testing.T) {
	if got := inferShellURL("https://example.com/api/upload", "/u/s.php", ""); got != "/u/s.php" {
		t.Fatalf("Location header inference = %q", got)
	}
	if got := inferShellURL("https://example.com/api/upload", "", `{"path":"uploads/x.php"}`); got != "https://example.com/uploads/x.php" {
		t.Fatalf("body inference = %q", got)
	}
	if got := inferShellURL("https://example.com/api/upload", "", "ok"); got != "" {
		t.Fatalf("no signal inference = %q, want empty", got)
	}
}

// TestFingerprintProbeAPIRunsRulesAndStores runs the sandbox probe endpoint end
// to end: the agent posts the response it fetched inside the sandbox, the
// platform applies the same rules as the direct endpoint.
func TestFingerprintProbeAPIRunsRulesAndStores(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	body := base64.StdEncoding.EncodeToString([]byte(`<html>wp-content </html>`))
	payload, _ := json.Marshal(map[string]any{
		"url":      "https://probe.example.com/",
		"status":   200,
		"headers":  map[string]string{"Server": "nginx"},
		"body_b64": body,
	})
	w := request("POST", "/api/tools/fingerprint/probe", string(payload))
	if w.Code != 200 {
		t.Fatalf("probe status = %d body=%s", w.Code, w.Body.String())
	}
	var out struct {
		Data struct {
			Fingerprint FingerPrint `json:"fingerprint"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("invalid probe response: %v", err)
	}
	if !strings.Contains(out.Data.Fingerprint.Fingerprint, "WordPress") {
		t.Fatalf("probe fingerprint = %q", out.Data.Fingerprint.Fingerprint)
	}
	t.Cleanup(func() {
		_, _ = s.m.PG().Exec(`DELETE FROM assets WHERE value=$1`, "https://probe.example.com/")
	})

	// Invalid input fails closed.
	w = request("POST", "/api/tools/fingerprint/probe", `{"url":"http://127.0.0.1/"}`)
	if w.Code == 200 {
		t.Fatalf("a loopback probe target must be rejected, got 200")
	}
	w = request("POST", "/api/tools/fingerprint/probe", `{"url":"https://x.example.com","body_b64":"%%%"}`)
	if w.Code != 400 {
		t.Fatalf("invalid base64 must be 400, got %d", w.Code)
	}
	_ = context.Background()
	_ = httptest.NewRecorder
}
