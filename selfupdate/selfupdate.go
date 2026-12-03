// Package selfupdate implements ARTEX's one-click update from the UI: fetch the new binary from a
// GitHub Release, verify it, stage it, and swap it in atomically on the next boot.
//
// Division of labour (see start.sh / start.bat):
//
//	the start script = a dumb supervisor loop, only deciding whether to relaunch by exit code
//	this package     = all the error-prone logic (download / SHA256 verify / smoke test / swap / rollback)
//
// The swap lives in Go rather than the scripts because SHA256 verification and the smoke test would
// have to be written twice for sh and bat (sha256sum / shasum / certutil) — precisely the step that
// must never be wrong. Swap in a binary that cannot run and the supervisor will faithfully relaunch
// it forever, leaving the user to rescue the machine by hand.
//
// A complete upgrade spans three process starts:
//
//  1. the old server receives /api/update/apply → download and verify → stage artex.new → exit 75
//  2. the script relaunches the old version → Bootstrap finds artex.new → verify + smoke test → swap → exit 75
//  3. the script relaunches, now the new version → Bootstrap records one attempt → clears the marker once startup succeeds
//
// Any failure reverts to the old version: if step 2 fails verification the staged file is deleted
// and the old version keeps running; if step 3 misses the marker three times in a row (it crashes
// before settling) artex.old is swapped back automatically.
package selfupdate

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// ExitRestart is the "supervisor, relaunch me" exit code (EX_TEMPFAIL). The start script reruns at
// once on seeing it, without counting it as a crash backoff. 0 means the user stopped the process
// normally (the script leaves its loop); anything else counts as a crash.
const ExitRestart = 75

// maxAttempts is how many starts are allowed after a swap. Each start of the new version bumps the
// count; surviving settleDelay clears the marker. Crashing maxAttempts times in a row means the new
// version cannot start at all, so it rolls back automatically.
const maxAttempts = 3

// Paths covers every file an upgrade touches, all anchored to the **directory holding the
// executable**. CWD is deliberately avoided: a service-style run may have / or any other path as its
// working directory, which would drop the staged file elsewhere and break the swap outright.
type Paths struct {
	Dir     string // directory holding the executable
	Current string // the running binary            artex      / artex.exe
	New     string // the staged new version         artex.new  / artex.new.exe
	Sum     string // sha256 of the new version (hex) artex.new.sha256 / artex.new.exe.sha256
	Old     string // previous version, backed up   artex.old  / artex.old.exe
	Marker  string // upgrade state marker           artex.upgrade.json
}

// ResolvePaths derives every upgrade path from the running executable.
//
// On Windows .new/.old must also carry the .exe suffix, otherwise both the smoke test and the
// post-swap execution fail; the suffix is stripped before reassembly so both platforms stay
// symmetric.
func ResolvePaths() (Paths, error) {
	exe, err := os.Executable()
	if err != nil {
		return Paths{}, fmt.Errorf("locating the executable: %w", err)
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	dir := filepath.Dir(exe)
	name := filepath.Base(exe)
	ext := filepath.Ext(name) // ".exe" on Windows, usually empty on Unix
	stem := strings.TrimSuffix(name, ext)

	join := func(suffix string) string { return filepath.Join(dir, stem+suffix+ext) }
	return Paths{
		Dir:     dir,
		Current: exe,
		New:     join(".new"),
		Sum:     join(".new") + ".sha256",
		Old:     join(".old"),
		Marker:  filepath.Join(dir, stem+".upgrade.json"),
	}, nil
}

// marker records the progress of one swap so a new version that will not start triggers an automatic rollback.
type marker struct {
	From     string `json:"from"`     // version before the upgrade
	To       string `json:"to"`       // target version
	Attempts int    `json:"attempts"` // starts attempted since the swap
	StagedAt int64  `json:"staged_at"`
}

func readMarker(path string) (marker, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return marker{}, false
	}
	var m marker
	if json.Unmarshal(b, &m) != nil {
		return marker{}, false
	}
	return m, true
}

func writeMarker(path string, m marker) error {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}

// cleanStaged removes the staged file. A successful swap, a failed verification and a user
// cancellation all go through it, so a leftover artex.new is never retried on the next boot.
func cleanStaged(p Paths) {
	_ = os.Remove(p.New)
	_ = os.Remove(p.Sum)
}

// CompareVersions compares two version numbers, returning -1/0/1 (a<b / a==b / a>b).
// ok=false means at least one side is not a comparable version number (a local dev build's "dev",
// or git describe's "0.3.7-2-gabc1234-dirty"). The caller must then disable one-click update,
// otherwise a work-in-progress build gets "upgraded" to a release and uncommitted changes are
// overwritten.
func CompareVersions(a, b string) (int, bool) {
	av, aok := parseVersion(a)
	bv, bok := parseVersion(b)
	if !aok || !bok {
		return 0, false
	}
	for i := range 3 {
		if av[i] != bv[i] {
			if av[i] < bv[i] {
				return -1, true
			}
			return 1, true
		}
	}
	return 0, true
}

// parseVersion parses a "v0.3.7" / "0.3.7" version number into [3]int.
//
// Only a clean three-part form is accepted: on non-tag builds build.sh uses git describe, yielding
// suffixed versions such as "0.3.7-2-gabc1234". Those must be judged incomparable rather than read
// as 0.3.7 — otherwise a dev build is mistaken for "up to date" or overwritten by a release.
func parseVersion(s string) ([3]int, bool) {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "v")
	if s == "" {
		return [3]int{}, false
	}
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return [3]int{}, false
	}
	var out [3]int
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return [3]int{}, false
		}
		out[i] = n
	}
	return out, true
}

// InDocker reports whether the process runs in a container. Under Docker a swap writes to the
// container's writable layer, so `docker compose up -d` recreating the container reverts to the
// image's bundled version — expected behaviour (the user is pulling a new image anyway), but the
// frontend needs to know so it can say so plainly.
func InDocker() bool {
	if _, err := os.Stat("/.dockerenv"); err == nil {
		return true
	}
	b, err := os.ReadFile("/proc/1/cgroup")
	if err != nil {
		return false
	}
	s := string(b)
	return strings.Contains(s, "docker") || strings.Contains(s, "containerd")
}
