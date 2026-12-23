//go:build unix

package agent

import (
	"os"
	"syscall"
)

// spillFileOwnedByCurrentUser reports whether fi was created by this process's
// user — the only owner whose mode chmod can change (chmod on another user's
// file fails with EPERM).
func spillFileOwnedByCurrentUser(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	return int(st.Uid) == os.Geteuid()
}
