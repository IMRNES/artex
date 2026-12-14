package server

// repairStrayKeyInArray repairs the single malformation that dominates the
// supervisor's real parse failures: the model writes the next top-level key
// while an array is still open, e.g.
//
//	"avoid":["a","b","next":["c"],"excluded":[]}
//
// The string "next" is a key, not an array element, so JSON rejects the ':'
// that follows it ("invalid character ':' after array element"). Measured on
// 14 production failures since the truncation guard landed, 8 were exactly this
// shape and the other 6 were truncation or object-level damage that cannot be
// repaired safely. The rewrite drops the stray key from the array, closes every
// open array, and re-emits the key in its object, which is what the model meant.
//
// It is only consulted after a strict decode fails, so a reply that already
// parses is never rewritten. Applied to 861 valid production replies it changed
// none of them.
func repairStrayKeyInArray(s string) string {
	var out []byte
	stack := []byte{}
	inStr := false
	esc := false
	strStart := -1
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inStr {
			out = append(out, c)
			if esc {
				esc = false
			} else if c == '\\' {
				esc = true
			} else if c == '"' {
				inStr = false
				// A string directly followed by ':' while the innermost open
				// container is an array is a key the model placed without
				// closing the array first.
				j := i + 1
				for j < len(s) && (s[j] == ' ' || s[j] == '\t' || s[j] == '\n' || s[j] == '\r') {
					j++
				}
				if j < len(s) && s[j] == ':' && len(stack) > 0 && stack[len(stack)-1] == '[' {
					key := append([]byte(nil), out[strStart:]...)
					out = out[:strStart]
					for len(out) > 0 && (out[len(out)-1] == ' ' || out[len(out)-1] == '\t' || out[len(out)-1] == '\n' || out[len(out)-1] == '\r') {
						out = out[:len(out)-1]
					}
					if len(out) > 0 && out[len(out)-1] == ',' {
						out = out[:len(out)-1]
					}
					for len(stack) > 0 && stack[len(stack)-1] == '[' {
						out = append(out, ']')
						stack = stack[:len(stack)-1]
					}
					out = append(out, ',')
					out = append(out, key...)
				}
			}
			continue
		}
		switch c {
		case '"':
			inStr = true
			strStart = len(out)
			out = append(out, c)
		case '[', '{':
			stack = append(stack, c)
			out = append(out, c)
		case ']', '}':
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
			out = append(out, c)
		default:
			out = append(out, c)
		}
	}
	return string(out)
}
