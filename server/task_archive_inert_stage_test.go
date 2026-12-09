package server

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A staging directory left without a journal has nothing to roll back, so a
// failure to remove it is housekeeping. It must not be reported as a recovery
// error: startup recovery is the only caller, and any error it returns disables
// the archive worker for the life of the process.
//
// This is the shape that stopped every archive in production from 2026-12-06: a
// workspace the runner pulled back from a Daytona sandbox was owned by the
// runner at 0o755, so the panel could not remove the staging copy. Nothing said
// the tree was merely leftover, and a restart re-ran the same failure.
func TestRecoverTaskArchiveStagesKeepsInertDirItCannotRemove(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	// An archive staging root with no journal.json: staging died before the plan
	// was written, or a previous cleanup stopped part-way.
	root := filepath.Join(taskArchiveRoot(m.dir), ".staging", "9")
	payload := filepath.Join(root, "payload", "files", "tasks", "31", "i26095", "res")
	if err := os.MkdirAll(payload, 0o755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(payload, "j115_deposit115.hdr")
	if err := os.WriteFile(file, []byte("fixture"), 0o644); err != nil {
		t.Fatal(err)
	}
	restoreRemove := stubInertRemoval(t, errors.New("unlinkat "+file+": permission denied"))

	if err := recoverTaskArchiveStages(m.dir, m.pg); err != nil {
		t.Fatalf("an unremovable inert staging directory was reported as a recovery failure: %v", err)
	}
	if !restoreRemove.called() {
		t.Fatal("recovery never tried to remove the inert directory")
	}
	// The tree is kept, not silently lost: an operator can remove it once they
	// have the owner's cooperation.
	if _, err := os.Stat(file); err != nil {
		t.Fatalf("inert directory was removed: %v", err)
	}
}

// The same rule for a restore staging directory: without a restore journal there
// is nothing to roll back.
func TestRecoverTaskArchiveRestoreStagesKeepsInertDirItCannotRemove(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	root := filepath.Join(taskArchiveRoot(m.dir), ".restore", "9")
	files := filepath.Join(root, "files")
	if err := os.MkdirAll(files, 0o755); err != nil {
		t.Fatal(err)
	}
	restoreRemove := stubInertRemoval(t, errors.New("unlinkat "+files+": permission denied"))

	if err := recoverTaskArchiveRestoreStages(m.dir, m.pg); err != nil {
		t.Fatalf("an unremovable inert restore directory was reported as a recovery failure: %v", err)
	}
	if !restoreRemove.called() {
		t.Fatal("recovery never tried to remove the inert restore directory")
	}
	if _, err := os.Stat(files); err != nil {
		t.Fatalf("inert restore directory was removed: %v", err)
	}
}

// A staging directory whose journal is unreadable is a real recovery problem and
// must still be reported: the moves are unknown, so recovery cannot prove the
// tree is inert. This guards the boundary of the rule above.
func TestRecoverTaskArchiveStagesStillReportsBrokenJournal(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	root := filepath.Join(taskArchiveRoot(m.dir), ".staging", "9")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "journal.json"), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	err = recoverTaskArchiveStages(m.dir, m.pg)
	if err == nil {
		t.Fatal("a corrupt staging journal was treated as inert")
	}
	// The entry name is what the operator sees in the log, so the error must name
	// it: several staging directories can be present at once.
	if !strings.Contains(err.Error(), filepath.Base(root)) {
		t.Errorf("error %q does not name the staging directory", err)
	}
}

// inertRemoval records whether the stubbed removal ran.
type inertRemoval struct{ runs int }

func (r *inertRemoval) called() bool { return r.runs > 0 }

// stubInertRemoval replaces the inert-directory removal with one that fails, and
// restores it when the test ends.
func stubInertRemoval(t *testing.T, failure error) *inertRemoval {
	t.Helper()
	rec := &inertRemoval{}
	original := removeInertStageDir
	removeInertStageDir = func(string) error {
		rec.runs++
		return failure
	}
	t.Cleanup(func() { removeInertStageDir = original })
	return rec
}
