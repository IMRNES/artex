//go:build unix

package server

import (
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
)

// Bump the version when recursive permission migration rules change. This state
// is outside task archives and agent-writable workspaces. It records completed
// migrations, not a security audit of arbitrary files agents create afterwards.
const execPermissionCacheDir = ".exec-permissions-v1"

var errExecPermissionTreeChanged = errors.New("directory changed during permission migration")

// errExecPermissionHardLinkSkipped marks a walk that left a hard-linked file
// untouched. Sharing it would also change the file at its other name, which
// may sit outside the run directory, so the file keeps its owner and mode.
// Like a tree that changed mid-walk, the walk is incomplete: no completion
// record is kept, the migration is retried on the next start, and startup
// itself is not blocked. A sysroot extracted into a run directory routinely
// contains hard-linked system binaries, and refusing the whole migration
// over one of them kept the server from starting at all.
var errExecPermissionHardLinkSkipped = errors.New("hard-linked file left unshared during permission migration")

type execPermissionCache struct {
	root             *os.Root
	dataDir          string
	uid              uint32
	reused, migrated int
}

func openExecPermissionCache(dataDir string) (*execPermissionCache, error) {
	data, err := os.OpenRoot(dataDir)
	if err != nil {
		return nil, err
	}
	defer data.Close()
	info, err := data.Stat(".")
	if err != nil {
		return nil, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != 0 || info.Mode().Perm()&0o022 != 0 {
		// An executor able to replace the cache directory must not supply migration
		// records. Keep the original full walk for such deployments; the isolation
		// self-test still decides whether the server may start.
		log.Printf("[exec] permission migration cache unavailable: data directory is not root-owned and write-protected; using full walk")
		return nil, nil
	}
	if err := data.Mkdir(execPermissionCacheDir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, err
	}
	// The checked parent is not writable by the executor, so it cannot swap this
	// entry between Lstat and OpenRoot. Do not follow an existing cache symlink.
	info, err = data.Lstat(execPermissionCacheDir)
	if err != nil {
		return nil, err
	}
	st, ok = info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || st.Uid != 0 || info.Mode().Perm() != 0o700 {
		return nil, fmt.Errorf("%s must be a root-owned 0700 directory", execPermissionCacheDir)
	}
	root, err := data.OpenRoot(execPermissionCacheDir)
	if err != nil {
		return nil, err
	}
	return &execPermissionCache{root: root, dataDir: dataDir}, nil
}

// execPermissionStartupError applies the startup policy to a migration
// result: an incomplete walk (tree changed mid-walk, or a hard-linked file
// left unshared) does not block startup and keeps no completion record, so
// it is retried on the next start. Genuine errors stay fatal. A skipped
// hard link is logged because the permission handoff for that inode is
// not complete: its owner and mode are unchanged, so access through a
// previous group is not revoked by starting up.
func execPermissionStartupError(path string, err error) error {
	if errors.Is(err, errExecPermissionHardLinkSkipped) {
		log.Printf("[exec] permission migration incomplete for %s: hard-linked file left unshared, owner and mode unchanged; no completion record kept, retrying on next start", path)
		return nil
	}
	if errors.Is(err, errExecPermissionTreeChanged) {
		return nil
	}
	return err
}

// share checks only the directory itself and the names directly inside it on a
// warm start. Changed/replaced roots, a changed executor identity, missing or
// invalid records, a new policy version, or a changed set of child names take
// the original no-follow recursive path.
//
// The child names are part of the signature because the directory mtime alone is
// not a reliable change signal: a file added within the same timestamp tick
// leaves the mtime untouched, and filesystems quantize that tick (this host's
// /tmp reports ~20 ms), so an entry added right after a recorded walk would be
// served from the cache and never shared with the executor group.
func (c *execPermissionCache) share(path string, gid int, migrate func() error) error {
	if c == nil {
		// No completion record: retain the original best-effort walk.
		return execPermissionStartupError(path, migrate())
	}
	before, beforeSignature, err := execPermissionSignature(path)
	if err != nil {
		return err
	}
	if beforeSignature == "" { // Files and links immediately inside old task roots.
		// No directory signature, so no completion record either way, but the
		// startup policy is the same as for a directory walk: a hard-linked or
		// concurrently changed legacy file must not abort startup only because
		// the cache is on.
		return execPermissionStartupError(path, migrate())
	}
	rel, err := filepath.Rel(c.dataDir, path)
	if err != nil || !filepath.IsLocal(rel) {
		return fmt.Errorf("permission migration path %s is outside %s", path, c.dataDir)
	}
	name := fmt.Sprintf("%x", sha256.Sum256([]byte(rel)))
	if c.matches(name, fmt.Sprintf("%d %d\n%s", c.uid, gid, beforeSignature)) {
		c.reused++
		return nil
	}
	// Remove an obsolete record before starting: a failed or interrupted pass
	// must never leave a completion record that could become valid again.
	if err := c.root.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := migrate(); err != nil {
		// An incomplete walk must not leave a completion record.
		return execPermissionStartupError(path, err)
	}
	after, signature, err := execPermissionSignature(path)
	if err != nil {
		return err
	}
	if signature == "" || !os.SameFile(before, after) {
		return fmt.Errorf("permission migration directory changed: %s", path)
	}
	// The walk rewrites the modes the signature carries, so the recorded
	// signature is the post-walk one by design. What must not have changed is the
	// set of names it covered, or the mtime that says nothing was added while it
	// ran: otherwise an entry created after the walk's directory snapshot is
	// missing from the migration, and certifying the post-walk signature would
	// leave it unshared forever (the mtime alone does not catch it — a filesystem
	// quantizes that tick to milliseconds, this host's /tmp to ~20 ms).
	if beforeNames := execPermissionNamesFromSignature(beforeSignature); beforeNames != execPermissionNamesFromSignature(signature) {
		return nil
	}
	if !before.ModTime().Equal(after.ModTime()) {
		// Do not certify that newer directory snapshot; retry on the next start.
		return nil
	}
	// Publish only a complete record, never write through a pre-existing name.
	tmp := ".tmp-" + rand.Text()
	f, err := c.root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer c.root.Remove(tmp)
	_, writeErr := io.WriteString(f, fmt.Sprintf("%d %d\n%s", c.uid, gid, signature))
	syncErr := f.Sync()
	closeErr := f.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		return err
	}
	if err := c.root.Rename(tmp, name); err != nil {
		return err
	}
	c.migrated++
	return nil
}

// execPermissionSignature returns the directory's change signature: identity,
// owner, mode, mtime, and the sorted names directly inside it.
//
// The names are what makes a warm start safe. A directory's mtime is not a
// reliable "a child was added" signal: an entry created within the same
// timestamp tick leaves it unchanged, and filesystems quantize that tick (this
// host's /tmp resolves to ~20 ms), so a file added just after a recorded walk
// would match the old signature and never be shared with the executor group.
// The names are of the children only; their own modes are covered by each
// child's own record.
func execPermissionSignature(path string) (os.FileInfo, string, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() {
		return info, "", err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return info, "", fmt.Errorf("no ownership information for %s", path)
	}
	names, err := execPermissionChildNames(path)
	if err != nil {
		return info, "", err
	}
	return info, fmt.Sprintf("%d %d %d %d %o %d %s\n", st.Dev, st.Ino, st.Uid, st.Gid,
		info.Mode(), info.ModTime().UnixNano(), names), nil
}

// execPermissionChildNames is a stable digest of the entry names directly inside
// path, so adding, removing or renaming one changes the signature even when the
// directory mtime does not move.
func execPermissionChildNames(path string) (string, error) {
	entries, err := os.ReadDir(path)
	if err != nil {
		return "", err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	sum := sha256.Sum256([]byte(strings.Join(names, "\x00")))
	return fmt.Sprintf("%x", sum), nil
}

// execPermissionNamesFromSignature returns the child-name digest a signature
// carries, so a walk can tell whether the set of names it covered is still the
// set on disk.
func execPermissionNamesFromSignature(signature string) string {
	fields := strings.Fields(signature)
	if len(fields) < 7 {
		return ""
	}
	return fields[6]
}

func (c *execPermissionCache) matches(name, signature string) bool {
	f, err := c.root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return false
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != 0 || st.Nlink != 1 {
		return false
	}
	b, err := io.ReadAll(io.LimitReader(f, 512))
	return err == nil && string(b) == signature
}
