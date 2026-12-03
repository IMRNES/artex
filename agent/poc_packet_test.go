package agent

import (
	"strings"
	"testing"
)

// poc_packet_test.go — regression tests for POC packet normalisation/validation: the malformed
// input shapes the model commonly produces (curl / bare URL / missing version / missing blank line /
// prose) must all either be salvaged or explicitly rejected.

func TestNormalizeCurlToRaw(t *testing.T) {
	got := NormalizePocPacket(`curl -X POST 'http://127.0.0.1:18992/api/login' -H 'Content-Type: application/json' -d '{"user":"admin","pass":"123"}'`)
	want := "POST /api/login HTTP/1.1\nHost: 127.0.0.1:18992\nContent-Type: application/json\n\n{\"user\":\"admin\",\"pass\":\"123\"}\n"
	if got != want {
		t.Fatalf("curl conversion failed:\n got: %q\nwant: %q", got, want)
	}
}

func TestNormalizeBareURL(t *testing.T) {
	got := NormalizePocPacket("http://target.com/a/b?x=1")
	want := "GET /a/b?x=1 HTTP/1.1\nHost: target.com\n"
	if got != want {
		t.Fatalf("bare URL conversion failed:\n got: %q\nwant: %q", got, want)
	}
}

func TestNormalizeMissingBlankLine(t *testing.T) {
	got := NormalizePocPacket("POST /x HTTP/1.1\nHost: a.com\nContent-Type: application/x-www-form-urlencoded\nuser=admin&pass=1")
	if validatePocPacket(got) != "" || got == "" {
		t.Fatalf("a missing blank line should be filled in and validate clean: %q", got)
	}
	// There must be a blank line between headers and body (Repeater requires it for a direct paste)
	if !containsBlankLine(got) {
		t.Fatalf("still no blank line between headers and body after normalisation: %q", got)
	}
}

func TestValidateRejectsProse(t *testing.T) {
	if msg := validatePocPacket("This endpoint is SQL-injectable; the orderId parameter is unfiltered"); msg == "" {
		t.Fatal("prose must be rejected (with format instructions returned)")
	}
	if msg := validatePocPacket(""); msg != "" {
		t.Fatal("an empty packet (omitted for a non-HTTP vulnerability) must be allowed through")
	}
}

func TestValidateGoodPacketPasses(t *testing.T) {
	pkt := "GET /api/order/detail?orderId=1%27 HTTP/1.1\nHost: 127.0.0.1:18992\n"
	if msg := validatePocPacket(pkt); msg != "" {
		t.Fatalf("a standard GET packet should pass: %s", msg)
	}
	pkt2 := "POST /api/order/cancel HTTP/1.1\nHost: 127.0.0.1:18992\nContent-Type: application/x-www-form-urlencoded\nContent-Length: 9\n\norderId=1"
	if msg := validatePocPacket(pkt2); msg != "" {
		t.Fatalf("a standard POST packet should pass: %s", msg)
	}
}

func containsBlankLine(s string) bool {
	lines := pocSplitLines(s)
	for i := 1; i < len(lines); i++ { // skip the request line
		if lines[i] == "" {
			return true
		}
	}
	return false
}

func pocSplitLines(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	out = append(out, s[start:])
	return out
}

func TestExtractFromEvidence(t *testing.T) {
	ev := "Verification command (Repeater raw-packet replay):\n```\nGET /?cmd=id HTTP/1.1\nHost: 127.0.0.1:18992\nUser-Agent: curl/8.5.0\n\n```\nOutput: uid=0(root)."
	got := ExtractPacketFromEvidence(ev)
	if got == "" || !strings.Contains(got, "GET /?cmd=id HTTP/1.1") || !strings.Contains(got, "Host: 127.0.0.1:18992") {
		t.Fatalf("evidence extraction failed: %q", got)
	}
	// Text without a packet should return empty
	if ExtractPacketFromEvidence("The endpoint is injectable; remediation recommended") != "" {
		t.Fatal("evidence with no raw packet should extract nothing")
	}
}
