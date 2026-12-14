package server

import (
	"bytes"
	"log"
	"strings"
	"testing"
)

// TestSupervisorOutcomeIsNotLoggedAsError pins the fix for the false-error
// classification in the log sink.
//
// The sink derives a level for plain log.Printf lines by scanning for keywords
// such as "failed", because those lines carry no level of their own. The
// supervisor used to log its outcome with log.Printf while quoting the model's
// assessment, and that narrative routinely described earlier failures ("workers
// failed ~10 times to pass calls as an array"). Every successful hint injection
// was therefore persisted as level=error: 110 of the 1397 error rows in a 14h
// window were this false positive.
//
// logSupervisorOutcome is the real code path the supervisor calls. Production
// installs no slog handler, so slog's default handler writes through log.Logger
// as "INFO [supervisor] ..." — which is what this test drives, and what parseLog
// then classifies.
func TestSupervisorOutcomeIsNotLoggedAsError(t *testing.T) {
	// A representative assessment: it mentions failure but reports success.
	ep := supervisorEpisode{
		Phase:      "recon",
		Assessment: "injected 13 hints: workers failed ~10 times to pass calls as an array; login surface mapped",
	}

	var buf bytes.Buffer
	prevOut := log.Writer()
	prevFlags := log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(log.LstdFlags) // what StartLogCapture configures
	defer func() {
		log.SetOutput(prevOut)
		log.SetFlags(prevFlags)
	}()

	logSupervisorOutcome("62", ep, []string{"do not repeat: retry the same path"})

	line := strings.TrimSpace(buf.String())
	if line == "" {
		t.Fatal("nothing was logged")
	}
	got := parseLog(line)
	if got.Level != "info" {
		t.Errorf("successful intervention classified as %q, want info: %q", got.Level, line)
	}
	if got.Tag != "supervisor" {
		t.Errorf("tag = %q, want supervisor", got.Tag)
	}
	if !strings.Contains(got.Text, "injected hints") {
		t.Errorf("outcome not recorded in the line: %q", got.Text)
	}

	// The no-intervention path must classify the same way.
	buf.Reset()
	logSupervisorOutcome("62", ep, nil)
	if got := parseLog(strings.TrimSpace(buf.String())); got.Level != "info" {
		t.Errorf("no-intervention outcome classified as %q, want info", got.Level)
	}

	// Guard that the test is meaningful: the same narrative on a plain
	// log.Printf line (the old form) IS an error by keyword.
	if lvl := levelOf("[supervisor] task 62: injected 1 hints: " + ep.Assessment); lvl != "error" {
		t.Fatalf("keyword fallback = %q, want error; the false-positive premise no longer holds", lvl)
	}
}
