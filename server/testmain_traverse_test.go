package server

import (
	"fmt"
	"os"
	"path/filepath"
)

// execTraversable reports why the executor identity (uid DefaultExecUID, gid
// DefaultExecGID) could not reach dir, or nil when it can. The executor has no
// supplementary groups, so a directory is reachable only when every component
// from the filesystem root down grants execute to "other", or grants it to a
// group the executor is in. Only the "other" bit is checked here: the executor
// is not root and is not in any directory's owning group unless the test made it
// so, and a directory that grants only owner access is exactly the case this
// guards.
func execTraversable(dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	for p := abs; ; {
		fi, err := os.Stat(p)
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		if !fi.IsDir() {
			return fmt.Errorf("%s: not a directory", p)
		}
		if fi.Mode().Perm()&0o001 == 0 {
			return fmt.Errorf("%s: mode %04o grants no execute to other", p, fi.Mode().Perm())
		}
		parent := filepath.Dir(p)
		if parent == p {
			return nil
		}
		p = parent
	}
}
