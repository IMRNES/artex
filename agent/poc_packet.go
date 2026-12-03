package agent

// poc_packet.go — POC request-packet validation and normalisation:
//   report_finding's packet field must be a complete raw HTTP request packet (pasteable straight
//   into Repeater for a replay). Mistakes the model commonly makes: handing over a curl command, a
//   bare URL, prose, or no blank line between headers and body. Normalisation here is lenient
//   (fills in the HTTP version, Host and blank line; strips the curl prefix), and anything
//   unsalvageable returns explicit format instructions so the model corrects itself — a half-baked
//   packet must never reach the database and leave the user to fix it by hand.

import (
	"fmt"
	"net/url"
	"strings"
)

// httpMethods is used to validate the request line.
var httpMethods = map[string]bool{
	"GET": true, "POST": true, "PUT": true, "DELETE": true, "PATCH": true,
	"HEAD": true, "OPTIONS": true,
}

// NormalizePocPacket normalises a POC request packet:
//  1. a curl command → a raw packet (parsing -X method / -H headers / -d body / the URL);
//  2. a bare URL (http://host/path) → a GET packet;
//  3. a request line with no HTTP version → append " HTTP/1.1";
//  4. a request body but no blank line before it → insert one;
//  5. no Host header when it can be inferred from the request line/URL → add Host.
//
// Returns the normalised packet; anything that is not HTTP-shaped comes back unchanged (the caller decides whether to reject it).
func NormalizePocPacket(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	// 1) a curl command
	if strings.HasPrefix(s, "curl ") {
		if conv := curlToRawPacket(s); conv != "" {
			return conv
		}
		return s
	}
	// 2) a bare URL
	if strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") {
		if u, err := url.Parse(strings.Fields(s)[0]); err == nil && u.Host != "" {
			path := u.Path
			if path == "" {
				path = "/"
			}
			if u.RawQuery != "" {
				path += "?" + u.RawQuery
			}
			return fmt.Sprintf("GET %s HTTP/1.1\nHost: %s\n", path, u.Host)
		}
	}
	// 3) fill in the version on the request line
	lines := strings.Split(s, "\n")
	first := strings.TrimSpace(lines[0])
	if _, _, ok := splitRequestLine(first); ok && !strings.Contains(first, "HTTP/") {
		lines[0] = first + " HTTP/1.1"
		s = strings.Join(lines, "\n")
		lines = strings.Split(s, "\n")
	}
	// 4) the blank line before the body: find the last header-looking line (xxx: yyy); if non-empty, non-header content follows directly, insert one
	sep := findHeaderBodySplit(lines)
	if sep >= 0 && sep < len(lines) {
		// Leave an existing blank line alone; otherwise insert one after the header block
		hasBlank := false
		for _, l := range lines[sep:] {
			if strings.TrimSpace(l) == "" {
				hasBlank = true
				break
			}
		}
		if !hasBlank {
			out := append([]string{}, lines[:sep]...)
			out = append(out, "", strings.TrimSpace(strings.Join(lines[sep:], "\n")))
			s = strings.Join(out, "\n")
		}
	}
	// 5) the Host header
	if !hasHostLine(s) {
		if host := guessHost(s); host != "" {
			parts := strings.SplitN(s, "\n", 2)
			if len(parts) == 2 {
				s = parts[0] + "\nHost: " + host + "\n" + parts[1]
			} else {
				s = parts[0] + "\nHost: " + host + "\n"
			}
		}
	}
	return strings.TrimRight(s, "\n") + "\n"
}

// ValidatePocPacketFor validates before reporting: returns "" when valid (or when a non-HTTP
// vulnerability omits the packet); returns format instructions when the content is not a raw packet
// (the model resends accordingly).
func validatePocPacket(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "" // a non-HTTP vulnerability may omit it
	}
	norm := NormalizePocPacket(s)
	first := strings.TrimSpace(strings.SplitN(norm, "\n", 2)[0])
	method, _, ok := splitRequestLine(first)
	if !ok || !httpMethods[method] {
		return "packet is malformed: it must be a complete raw HTTP request packet whose first line looks like 'GET /path HTTP/1.1' or 'POST /path HTTP/1.1', followed by headers such as Host, a blank line, then the body. Do not send a curl command, a bare URL or prose (those are converted automatically, but your packet must itself be complete). Example:\nPOST /api/login HTTP/1.1\nHost: target.com\nContent-Type: application/x-www-form-urlencoded\n\nuser=admin&pass=123456"
	}
	if !hasHostLine(norm) {
		return "packet is missing the Host header: the second line must be 'Host: <target host>', otherwise it cannot be replayed directly. Add it and resend report_finding."
	}
	return ""
}

// ---- Normalisation helpers ----

func splitRequestLine(line string) (method, path string, ok bool) {
	f := strings.Fields(line)
	if len(f) < 2 {
		return "", "", false
	}
	m := strings.ToUpper(f[0])
	if !httpMethods[m] {
		return "", "", false
	}
	return m, f[1], true
}

func hasHostLine(s string) bool {
	for _, l := range strings.Split(s, "\n") {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(strings.ToLower(t), "host:") {
			return true
		}
	}
	return false
}

// guessHost infers Host from the request-line path (the //host/path form) or a URL inside the packet.
func guessHost(s string) string {
	first := strings.TrimSpace(strings.SplitN(s, "\n", 2)[0])
	f := strings.Fields(first)
	if len(f) >= 2 {
		p := f[1]
		if strings.HasPrefix(p, "http://") || strings.HasPrefix(p, "https://") {
			if u, err := url.Parse(p); err == nil {
				return u.Host
			}
		}
	}
	// The absolute-URI form (a proxy request): GET http://host/path HTTP/1.1
	for _, l := range strings.Split(s, "\n") {
		t := strings.TrimSpace(l)
		if u, err := url.Parse(t); err == nil && u.Host != "" && (strings.HasPrefix(t, "http://") || strings.HasPrefix(t, "https://")) {
			return u.Host
		}
	}
	return ""
}

// findHeaderBodySplit finds the line index where the header block ends (the body follows): the line after the last "k: v" line.
func findHeaderBodySplit(lines []string) int {
	lastHeader := -1
	for i, l := range lines[1:] {
		t := strings.TrimSpace(l)
		if t == "" {
			break // a blank line already exists
		}
		if strings.Contains(t, ":") && !strings.HasPrefix(t, "\"") {
			lastHeader = i + 1
		} else if lastHeader >= 0 {
			// The first non-header line after the block is where the body starts
			return i + 1
		}
	}
	return -1
}

// curlToRawPacket turns a curl command into a raw packet (the common forms; returns "" when it cannot).
func curlToRawPacket(s string) string {
	method := "GET"
	var headers []string
	var body string
	var rawURL string
	fields := splitShellFields(s)
	for i := 1; i < len(fields); i++ {
		f := fields[i]
		switch {
		case f == "-X" && i+1 < len(fields):
			method = strings.ToUpper(fields[i+1])
			i++
		case f == "-H" && i+1 < len(fields):
			headers = append(headers, fields[i+1])
			i++
		case (f == "-d" || f == "--data" || f == "--data-raw" || f == "--data-binary") && i+1 < len(fields):
			body = fields[i+1]
			if method == "GET" {
				method = "POST"
			}
			i++
		case strings.HasPrefix(f, "http://") || strings.HasPrefix(f, "https://"):
			rawURL = strings.Trim(f, "'\"")
		}
	}
	if rawURL == "" {
		return ""
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return ""
	}
	path := u.Path
	if path == "" {
		path = "/"
	}
	if u.RawQuery != "" {
		path += "?" + u.RawQuery
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s HTTP/1.1\nHost: %s\n", method, path, u.Host)
	hasCT := false
	for _, h := range headers {
		b.WriteString(h + "\n")
		if strings.HasPrefix(strings.ToLower(h), "content-type:") {
			hasCT = true
		}
	}
	if body != "" {
		if !hasCT {
			b.WriteString("Content-Type: application/x-www-form-urlencoded\n")
		}
		b.WriteString("\n" + body + "\n")
	}
	return b.String()
}

// splitShellFields is a simple shell tokeniser (single and double quotes).
func splitShellFields(s string) []string {
	var out []string
	var cur strings.Builder
	var quote byte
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
		case c == ' ' || c == '\t' || c == '\n':
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteByte(c)
		}
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

// ExtractPacketFromEvidence pulls a POC request packet out of evidence text (the fallback layer for
// report_finding): the model sometimes writes the full raw packet into evidence instead of passing
// the packet field — the user wants something replayable on arrival, so extraction here is lenient:
//  1. prefer content inside a ``` fenced code block that looks like a raw packet;
//  2. otherwise take the first "METHOD /path HTTP/1.x" line through to the end of the packet (the
//     blank line plus body, or up to the next heading line).
//
// Returns "" when evidence contains no extractable raw packet.
func ExtractPacketFromEvidence(evidence string) string {
	if evidence == "" {
		return ""
	}
	// 1) a fenced code block
	var fenceBest string
	inFence := false
	var buf []string
	for _, line := range strings.Split(evidence, "\n") {
		if strings.TrimSpace(line) == "```" {
			if inFence {
				cand := strings.Join(buf, "\n")
				if n := NormalizePocPacket(cand); validatePocPacket(n) == "" && looksRawHTTP(n) {
					if len(n) > len(fenceBest) {
						fenceBest = n
					}
				}
				inFence = false
				buf = nil
				continue
			}
			inFence = true
			buf = nil
			continue
		}
		if inFence {
			buf = append(buf, line)
		}
	}
	if fenceBest != "" {
		return fenceBest
	}
	// 2) find the line where the raw packet starts (GET/POST/... /path HTTP/1.x)
	lines := strings.Split(evidence, "\n")
	start := -1
	for i, l := range lines {
		if isRawRequestLine(l) {
			start = i
			break
		}
	}
	if start < 0 {
		return ""
	}
	// Collect through to the end of the packet: consecutive request line + headers + blank line + body, stopping at a heading-like line after the blank line (=== /【】/#) or a second request line
	var out []string
	blank := false
	for i := start; i < len(lines); i++ {
		l := lines[i]
		if strings.TrimSpace(l) == "" {
			if !blank {
				out = append(out, "")
				blank = true
				continue
			}
			break // a second consecutive blank line ends the packet
		}
		if blank && isHeadingLine(l) {
			break
		}
		if !blank && i > start && isRawRequestLine(l) {
			break // a second request line starts a new section
		}
		out = append(out, l)
	}
	cand := strings.Join(out, "\n")
	if n := NormalizePocPacket(cand); validatePocPacket(n) == "" && looksRawHTTP(n) {
		return n
	}
	return ""
}

// isRawRequestLine matches the "GET /path HTTP/1.1" shape (at the start of the line, no leading text).
func isRawRequestLine(l string) bool {
	t := strings.TrimLeft(l, " 	")
	f := strings.Fields(t)
	if len(f) != 3 || !strings.HasPrefix(f[2], "HTTP/") {
		return false
	}
	return httpMethods[strings.ToUpper(f[0])]
}

// isHeadingLine matches a heading/separator shape (prose, not packet content).
func isHeadingLine(l string) bool {
	t := strings.TrimSpace(l)
	return strings.HasPrefix(t, "===") || strings.HasPrefix(t, "---") ||
		strings.HasPrefix(t, "【") || strings.HasPrefix(t, "#") ||
		strings.HasPrefix(t, "**") || strings.HasPrefix(t, "（")
}

// looksRawHTTP considers extraction successful only when the result is still a standard request line after normalisation.
func looksRawHTTP(s string) bool {
	first := strings.TrimSpace(strings.SplitN(s, "\n", 2)[0])
	_, _, ok := splitRequestLine(first)
	return ok && hasHostLine(s)
}
