//go:build unix

package sandbox

import (
	"os"
	"path/filepath"
	"syscall"
)

// shareDirWithParentGroup makes a directory the runner created usable by every
// identity that has to manage the task tree: it takes the parent's group, is
// group-writable, and carries setgid so entries created below it keep that group.
//
// The runner owns what it pulls back from a sandbox, but the panel is the one
// that reads it and, for a task archive, renames and deletes it. Both identities
// share one group, so the tree is made group-writable rather than owner-only. A
// directory left at 0o755 owned by the runner cannot be removed by the panel,
// and the archive worker disables itself for the life of the process when its
// staging cleanup fails.
//
// A directory owned by someone else is left alone: chown and chmod would fail
// with EPERM, and it is not this process's to re-group.
func shareDirWithParentGroup(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Geteuid() {
		return nil
	}
	parent, err := os.Stat(filepath.Dir(path))
	if err != nil {
		return err
	}
	pst, ok := parent.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	if int(st.Gid) != int(pst.Gid) {
		if err := os.Chown(path, -1, int(pst.Gid)); err != nil {
			return err
		}
	}
	if info.Mode().Perm() == 0o775 && info.Mode()&os.ModeSetgid != 0 {
		return nil
	}
	return os.Chmod(path, 0o775|os.ModeSetgid)
}
