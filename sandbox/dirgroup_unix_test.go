package sandbox

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// A directory the runner pulls back from a sandbox must be usable by the panel,
// which is a different identity in the same group. Left owner-only (0o755 owned
// by the runner) the panel cannot remove the task tree, and the archive worker
// disables itself when its staging cleanup fails.
func TestPullDirSharesNewDirectoryWithParentGroup(t *testing.T) {
	parent := t.TempDir()
	// Give the parent a group the test process is a member of, so chgrp is
	// permitted; on a host where that is impossible the assertion below still
	// checks the mode, which is the part the panel needs to delete entries.
	group := os.Getgid()
	if st, ok := statOwner(parent); ok && int(st.Gid) != group {
		group = int(st.Gid)
	}
	local := filepath.Join(parent, "workspace", "i1", "res")
	if err := os.MkdirAll(local, 0o775); err != nil {
		t.Fatal(err)
	}
	if err := shareDirWithParentGroup(local); err != nil {
		t.Fatalf("share: %v", err)
	}
	info, err := os.Lstat(local)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o775 {
		t.Errorf("mode = %o, want 775: the panel cannot delete entries in a directory it cannot write", info.Mode().Perm())
	}
	if info.Mode()&os.ModeSetgid == 0 {
		t.Error("setgid not set: entries created below keep the runner's group instead of the shared one")
	}
	if st, ok := statOwner(local); ok {
		if want := groupOf(parent); int(st.Gid) != want {
			t.Errorf("group = %d, want the parent's %d", st.Gid, want)
		}
	}
}

// shareDirWithParentGroup must not touch a directory it does not own: chown and
// chmod would fail with EPERM, and the tree is not this process's to re-group.
func TestShareDirWithParentGroupSkipsForeignDirectory(t *testing.T) {
	dir := t.TempDir()
	// A directory the test process does not own. Only root can create one, so
	// this case is skipped where it cannot be set up.
	if os.Geteuid() != 0 {
		t.Skip("requires root to create a directory owned by another identity")
	}
	foreign := filepath.Join(dir, "foreign")
	if err := os.Mkdir(foreign, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(foreign, 4242, 4242); err != nil {
		t.Skipf("chown unavailable: %v", err)
	}
	if err := shareDirWithParentGroup(foreign); err != nil {
		t.Fatalf("share refused a foreign directory instead of skipping it: %v", err)
	}
	info, err := os.Lstat(foreign)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o755 {
		t.Errorf("mode = %o, want 0755 untouched", info.Mode().Perm())
	}
}

func statOwner(path string) (*syscall.Stat_t, bool) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return st, ok
}

func groupOf(path string) int {
	if st, ok := statOwner(path); ok {
		return int(st.Gid)
	}
	return os.Getgid()
}
