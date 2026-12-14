package main

import (
	"context"
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestVersionFlagPrintsAndExitsWithoutStarting is the regression test for the
// trap that wedged a live deployment.
//
// `artex version` — a positional argument, which flag.Parse leaves unread and
// does not reject — used to fall through to a full server boot. Run as root,
// the usual way an operator inspects a release binary, that boot resolves the
// executor drop and root-owns data/tasks, data/sessions and the key files. The
// unit's own unprivileged user could then no longer create a task directory or
// read jwt.key, and every agent command failed with
//
//	mkdir /opt/artex/data/tasks/<id>/i<N>: permission denied
//
// -version now prints the build version and returns before any state is
// touched. This asserts both halves: the version on stdout, and a data
// directory that is still empty afterwards.
func TestVersionFlagPrintsAndExitsWithoutStarting(t *testing.T) {
	if os.Getenv("ARTEX_TEST_VERSION_FLAG") == "1" {
		flag.CommandLine = flag.NewFlagSet("artex", flag.ContinueOnError)
		os.Args = []string{"artex", "-version", "-data", os.Getenv("ARTEX_TEST_VERSION_DATA")}
		os.Exit(run())
	}

	data := filepath.Join(t.TempDir(), "data")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestVersionFlagPrintsAndExitsWithoutStarting$")
	cmd.Env = append(os.Environ(),
		"ARTEX_TEST_VERSION_FLAG=1",
		"ARTEX_TEST_VERSION_DATA="+data,
	)
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("the process did not exit on its own; it started the server: %s", out)
	}
	if err != nil {
		t.Fatalf("-version exited non-zero: %v: %s", err, out)
	}
	got := strings.TrimSpace(string(out))
	if got == "" {
		t.Fatal("-version printed nothing")
	}
	if strings.Contains(got, "listening") || strings.Contains(got, "[sandbox]") {
		t.Fatalf("-version started the server: %s", out)
	}

	// The decisive assertion: no runtime state was prepared. A boot creates
	// data/tasks and data/sessions (and, as root, chowns them).
	if _, statErr := os.Stat(data); statErr == nil {
		entries, _ := os.ReadDir(data)
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("-version created runtime state under %s: %v", data, names)
	} else if !os.IsNotExist(statErr) {
		t.Fatalf("stat %s: %v", data, statErr)
	}
}
