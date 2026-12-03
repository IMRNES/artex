package server

// truncateStr truncates a string to max runes (the implementation used to live in
// server/carriers.go; it moved here when the three-carrier module was retired, and POC
// validation output still depends on it).
func truncateStr(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "…"
}
