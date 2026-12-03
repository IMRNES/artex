package agent

import "strings"

// truncateRunes truncates a string to max runes (the implementation used to live in
// tools_carriers.go; it moved here when the three-carrier module was retired, and POC
// validation output still depends on it).
func truncateRunes(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "…"
}

// vulnPreview truncates tool output or a packet preview (the implementation used to live in
// tools_vuln.go; it moved here when the vulnerability hub was retired, and the error previews of
// the frida/apimodel/screenshot tools still depend on it).
func vulnPreview(s string, max int) string {
	r := []rune(strings.TrimSpace(s))
	if len(r) <= max {
		return string(r)
	}
	return string(r[:max]) + "…(truncated)"
}
