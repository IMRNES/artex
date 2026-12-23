//go:build !unix

package agent

import "os"

// spillFileOwnedByCurrentUser: per-file ownership is not a portable concept
// outside Unix; keep the previous behaviour and let chmod decide.
func spillFileOwnedByCurrentUser(os.FileInfo) bool { return true }
