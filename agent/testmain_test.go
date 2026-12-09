package agent

import (
	"database/sql"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"testing"

	"github.com/Autumn-27/artex/db"
	_ "github.com/jackc/pgx/v5/stdlib"
)

// execTraversable reports why the executor identity (testExecID) could not reach
// dir, or nil when it can. The executor has no supplementary groups, so every
// component from the filesystem root down has to grant execute to "other".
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

// TestMain acquires a PostgreSQL advisory lock (7337741002) for the entire
// agent test suite so cross-package DELETE cleanup races with db/server
// packages are avoided when running `go test ./...`.
func TestMain(m *testing.M) {
	// Norma keeps background-task output in os.TempDir()/norma. The tests get a temp
	// directory of their own, so a session they start never writes the host's
	// <temp>/norma. It is world-writable and sticky like /tmp: MkdirTemp makes it
	// 0700, which an executor process could not traverse.
	//
	// The executor runs as uid 10001, so every directory between the temp dir and
	// the filesystem root must be traversable by "other". TMPDIR is inherited, and
	// a TMPDIR below a 0700 home (a root shell with TMPDIR=/root/.hermes/cache/scratch
	// is the usual case) leaves a component only root can pass, which shows up as
	// a spurious EACCES in the executor tests. Fall back to /tmp in that case
	// rather than running them against a directory the executor cannot reach.
	tmpBase := ""
	if dir := os.TempDir(); execTraversable(dir) == nil {
		tmpBase = dir
	} else if execTraversable("/tmp") == nil {
		tmpBase = "/tmp"
		log.Printf("test temp directory %s is unreachable by uid %d; using /tmp", dir, testExecID)
	} else {
		log.Fatalf("no temp directory reachable by uid %d: %s is not, /tmp is not", testExecID, os.TempDir())
	}
	tmp, err := os.MkdirTemp(tmpBase, "artex-test-tmp-")
	if err != nil {
		log.Fatalf("test temp directory: %v", err)
	}
	if err := os.Chmod(tmp, 0o777|os.ModeSticky); err != nil {
		os.RemoveAll(tmp)
		log.Fatalf("test temp directory: %v", err)
	}
	if err := execTraversable(tmp); err != nil {
		os.RemoveAll(tmp)
		log.Fatalf("test temp directory %s is unreachable by uid %d: %v", tmp, testExecID, err)
	}
	os.Setenv("TMPDIR", tmp)
	// run removes the temp directory on every exit path: os.Exit runs no defer.
	run := func() int {
		code := m.Run()
		os.RemoveAll(tmp)
		return code
	}
	// Own database per package (#80): with separate databases, packages stop
	// contending on shared tables and the advisory lock below stops
	// serializing go test ./... across packages.
	db.SuffixTestDatabase("agent")
	dsn, _, err := db.DSN()
	if err != nil {
		os.Exit(run())
	}
	conn, err := sql.Open("pgx", dsn)
	if err != nil || conn.Ping() != nil {
		os.Exit(run())
	}
	defer conn.Close()
	if _, err := conn.Exec(`SELECT pg_advisory_lock(7337741002)`); err != nil {
		os.Exit(run())
	}
	defer conn.Exec(`SELECT pg_advisory_unlock(7337741002)`) //nolint:errcheck
	os.Exit(run())
}
