package server

// report_evidence.go — report-time shaping of evidence/POC data (penetration edition
// enhancements).
// Fixes three problems observed in practice (measured on the task-3 report of 2026-11-20):
//  1. evidence often holds the raw structured JSON ({"by":"work#2","poc":"..."}), and
//     laying that straight into the report yields an escaped string blob — unwrap it and
//     emit the poc field as readable text.
//  2. packet is "several requests + comment lines" concatenated (----(followed by...)----),
//     which cannot be replayed when pasted into Burp/Yakit — split it into independent
//     request blocks, each in its own paragraph, with comment lines dropped.
//  3. some findings have an empty packet (the worker only wrote the curl command into
//     evidence) — extract the curl commands from the evidence text and convert them into
//     replayable raw HTTP request packets.

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// cleanFindingEvidence turns the evidence field into readable text.
// Structured JSON ({"by":..,"poc":..}) -> take only poc; plain text is returned as-is.
// The output gets layout enhancements (appendix readability):
//   - a blank line is inserted before each "N) step" line to group steps
//   - " -> output" is split onto its own indented line (command and response separated,
//     so each can be copied individually)
func cleanFindingEvidence(ev string) string {
	s := strings.TrimSpace(ev)
	if s == "" {
		return ""
	}
	if strings.HasPrefix(s, "{") {
		var obj map[string]any
		if err := json.Unmarshal([]byte(s), &obj); err == nil {
			if poc, ok := obj["poc"].(string); ok && strings.TrimSpace(poc) != "" {
				s = poc
			}
		}
	}
	return reflowEvidence(s)
}

// reflowEvidence applies layout enhancements: step grouping and command/output separation.
func reflowEvidence(s string) string {
	lines := strings.Split(s, "\n")
	var out []string
	stepRe := regexp.MustCompile(`^\s*\d+\)`)
	for _, l := range lines {
		l = strings.TrimRight(l, "\r")
		if stepRe.MatchString(l) {
			if len(out) > 0 && out[len(out)-1] != "" {
				out = append(out, "") // blank line between steps
			}
		}
		// split "curl ... -> output" into two lines: the command, then the indented response
		if i := strings.Index(l, " →"); i > 8 && strings.Contains(l[:i], "http") {
			cmd := strings.TrimSpace(l[:i])
			output := strings.TrimSpace(l[i+len(" →"):])
			out = append(out, cmd, "    ↳ "+output)
			continue
		}
		out = append(out, l)
	}
	// finally drop redundant blank lines
	var compact []string
	for i, l := range out {
		if l == "" && i > 0 && out[i-1] == "" {
			continue
		}
		compact = append(compact, l)
	}
	return strings.Join(compact, "\n")
}

// packetCommentLine recognizes "comment lines": separator lines (----), separators with a
// parenthetical note (----(...)----), and step-number lines (1) 2)) that follow a blank
// line and do not look like an HTTP header.
var packetNoiseRe = regexp.MustCompile(`^\s*-+\s*[（(]?[^)）]*[)）]?\s*-+\s*$`)

func isPacketNoise(line string) bool {
	t := strings.TrimSpace(line)
	if t == "" {
		return false
	}
	// bare separator line / separator with a parenthetical note
	if packetNoiseRe.MatchString(t) {
		return true
	}
	// a pure parenthetical note line (...) that does not have the HTTP header shape with an ASCII colon
	if strings.HasPrefix(t, "（") && strings.HasSuffix(t, "）") && !strings.Contains(t, ": ") {
		return true
	}
	return false
}

var rawRequestRe = regexp.MustCompile(`^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+\S+\s+HTTP/[0-9.]+$`)
var curlLineRe = regexp.MustCompile(`^\s*curl\s+`)

// cleanFindingPacket shapes a dirty packet into "one or more independent replayable
// request blocks". An empty return value means there is nothing to emit.
func cleanFindingPacket(pkt string) string {
	s := strings.TrimSpace(pkt)
	if s == "" {
		return ""
	}
	lines := strings.Split(s, "\n")
	var blocks []string
	var cur []string
	hasRequestLine := false

	flush := func() {
		if len(cur) > 0 && hasRequestLine {
			blk := strings.Join(cur, "\n")
			if strings.TrimSpace(blk) != "" {
				blocks = append(blocks, blk)
			}
		}
		cur = nil
		hasRequestLine = false
	}

	for _, l := range lines {
		t := strings.TrimSpace(l)
		if isPacketNoise(t) {
			continue // drop comment/separator lines
		}
		if rawRequestRe.MatchString(t) {
			if hasRequestLine {
				flush() // second request line: the previous block ends here
			}
			cur = append(cur, t)
			hasRequestLine = true
			continue
		}
		if hasRequestLine {
			cur = append(cur, l)
		}
	}
	flush()

	// blocks that are entirely curl commands (not yet converted) -> convert to raw packets
	for i, b := range blocks {
		if curlLineRe.MatchString(b) {
			blocks[i] = curlBlockToPacket(b)
		}
	}

	out := make([]string, 0, len(blocks))
	for _, b := range blocks {
		if strings.TrimSpace(b) != "" {
			out = append(out, b)
		}
	}
	if len(out) == 0 {
		return ""
	}
	if len(out) == 1 {
		return out[0] + "\n"
	}
	// multiple requests: number them (two-step chain: obtain the ticket first, then access with it)
	var sb strings.Builder
	for i, b := range out {
		fmt.Fprintf(&sb, "── Request %d/%d ──\n%s\n", i+1, len(out), b)
		if i < len(out)-1 {
			sb.WriteString("\n")
		}
	}
	return sb.String()
}

// splitShellQuote splits on whitespace while keeping words inside paired single/double quotes intact.
func splitShellQuote(s string) []string {
	var out []string
	var cur strings.Builder
	var quote byte
	flush := func() {
		if cur.Len() > 0 {
			out = append(out, cur.String())
			cur.Reset()
		}
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			} else {
				cur.WriteByte(c)
			}
		case c == '\'' || c == '"':
			quote = c
		case c == ' ' || c == '\t':
			flush()
		default:
			cur.WriteByte(c)
		}
	}
	flush()
	return out
}

// curlBlockToPacket converts one (possibly line-continued) curl command into a raw HTTP
// request packet. This is the simple version: -X method, -H headers, -d body, URL positional argument.
func curlBlockToPacket(cmd string) string {
	fields := splitShellQuote(cmd)
	if len(fields) < 2 || fields[0] != "curl" {
		return cmd
	}
	method := "GET"
	var targetURL string
	var headers []string
	var body string
	var bodyParts []string
	i := 1
	for i < len(fields) {
		f := fields[i]
		switch {
		case f == "-X" && i+1 < len(fields):
			method = fields[i+1]
			i += 2
		case (f == "-H" || f == "--header") && i+1 < len(fields):
			headers = append(headers, fields[i+1])
			i += 2
		case (f == "-d" || f == "--data" || f == "--data-raw" || f == "--data-binary") && i+1 < len(fields):
			bodyParts = append(bodyParts, fields[i+1])
			i += 2
		case strings.HasPrefix(f, "-"):
			i++ // ignore other flags
		default:
			if targetURL == "" {
				targetURL = strings.Trim(fields[i], `"'`)
			}
			i++
		}
	}
	if targetURL == "" {
		return cmd
	}
	u, err := url.Parse(targetURL)
	if err != nil || u.Host == "" {
		return cmd
	}
	if len(bodyParts) > 0 {
		body = strings.Join(bodyParts, " ")
		if method == "GET" {
			method = "POST"
		}
	}
	path := u.Path
	if path == "" {
		path = "/"
	}
	if u.RawQuery != "" {
		path += "?" + u.RawQuery
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "%s %s HTTP/1.1\n", method, path)
	fmt.Fprintf(&sb, "Host: %s\n", u.Host)
	for _, h := range headers {
		sb.WriteString(h + "\n")
	}
	if body != "" {
		if !hasHeaderLineI(headers, "content-type") {
			sb.WriteString("Content-Type: application/x-www-form-urlencoded\n")
		}
		sb.WriteString("\n")
		sb.WriteString(body + "\n")
	} else {
		sb.WriteString("\n")
	}
	return sb.String()
}

func hasHeaderLineI(headers []string, name string) bool {
	for _, h := range headers {
		if i := strings.Index(h, ":"); i > 0 && strings.EqualFold(strings.TrimSpace(h[:i]), name) {
			return true
		}
	}
	return false
}

// synthesizePacketFromEvidence, when evidence has no packet, extracts curl commands from the
// text and synthesizes a replayable request packet. Returns an empty string if none is found.
func synthesizePacketFromEvidence(evText string) string {
	if evText == "" {
		return ""
	}
	var curls []string
	for _, l := range strings.Split(evText, "\n") {
		t := strings.TrimSpace(l)
		// strip common step prefixes: 1) 2) ... and a "description:" prefix (description text followed by a curl command)
		for _, p := range []string{"1) ", "2) ", "3) ", "4) ", "5) ", "1)\t", "2)\t", "3)\t"} {
			t = strings.TrimPrefix(t, p)
		}
		if i := strings.Index(t, "curl "); i >= 0 {
			t = strings.TrimSpace(t[i:]) // cut from the start of curl (discard the description before it)
		}
		if curlLineRe.MatchString(t) && strings.Contains(t, "http") {
			// cut off the arrow-delimited output description at the end of the command (after -> ...)
			if j := strings.Index(t, " →"); j > 0 {
				t = strings.TrimSpace(t[:j])
			} else if j := strings.Index(t, "→"); j > 0 && j < len(t)-1 && isHan(t[j+len("→")]) {
				t = strings.TrimSpace(t[:j])
			}
			// drop a trailing parenthetical note (ending with (...))
			if strings.HasSuffix(t, "）") {
				if k := strings.LastIndex(t, "（"); k > 0 {
					t = strings.TrimSpace(t[:k])
				}
			}
			curls = append(curls, t)
		}
	}
	if len(curls) == 0 {
		return ""
	}
	// take at most 3 (chained PoCs are usually 2-3 steps)
	if len(curls) > 3 {
		curls = curls[:3]
	}
	var blocks []string
	for _, c := range curls {
		b := curlBlockToPacket(c)
		if b != c { // conversion succeeded
			blocks = append(blocks, b)
		}
	}
	if len(blocks) == 0 {
		return ""
	}
	if len(blocks) == 1 {
		return blocks[0]
	}
	var sb strings.Builder
	for i, b := range blocks {
		fmt.Fprintf(&sb, "── Request %d/%d ──\n%s\n", i+1, len(blocks), b)
		if i < len(blocks)-1 {
			sb.WriteString("\n")
		}
	}
	return sb.String()
}

// finalizeFindingForReport is the unified report-time shaping entry point:
// pktClean = the shaped packet; evClean = readable evidence;
// pktSynth = the request packet synthesized from evidence when the packet is empty (empty string = none).
func finalizeFindingForReport(pkt, evRaw string) (pktClean, evClean, pktSynth string) {
	evClean = cleanFindingEvidence(evRaw)
	pktClean = cleanFindingPacket(pkt)
	if strings.TrimSpace(pktClean) == "" {
		pktSynth = synthesizePacketFromEvidence(evClean)
	}
	return
}

func isHan(b byte) bool { return b >= 0xe4 && b <= 0xe9 } // first byte of a UTF-8 CJK character

// plainVerdict gives non-technical readers a one-line "what happened".
// It distills summary/evidence: the vulnerability summary sentence is preferred; technical
// details (URL/parameters/status codes) stay out of it — that is the appendix's job. Capped
// at ~110 characters.
func plainVerdict(f *db.DBFinding) string {
	base := strings.TrimSpace(f.Summary)
	if base == "" {
		if _, ec, _ := finalizeFindingForReport(f.Packet, f.Evidence); ec != "" {
			base = ec
		}
	}
	if base == "" {
		return "See the technical appendix for the verification process."
	}
	// cut at the first full sentence ending in a period/semicolon (the first sentence usually says what it is)
	for _, sep := range []string{"。", "；", ";"} {
		if i := strings.Index(base, sep); i > 20 && i < 120 {
			base = base[:i+len("。")]
			break
		}
	}
	r := []rune(base)
	if len(r) > 110 {
		r = r[:110]
		base = string(r) + "... (see the technical appendix for details)"
	}
	return base
}
