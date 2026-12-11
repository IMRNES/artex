package server

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestParseSupervisorEpisode(t *testing.T) {
	cases := []struct {
		name string
		raw  string
	}{
		{
			name: "plain_json",
			raw:  `{"phase":"enum","assessment":"healthy progress","avoid":[],"next":["check /api/users"],"excluded":[],"tested":[]}`,
		},
		{
			name: "fenced_with_prose",
			raw:  "Here is the analysis:\n```json\n{\"phase\":\"vuln_mapping\",\"assessment\":\"good\",\"avoid\":[\"retry\"],\"next\":[]}\n```\nDone.",
		},
		{
			name: "trailing_brace_after_json",
			raw:  `{"phase":"enum","assessment":"ok","avoid":[],"next":["step 1"]} trailing note with } brace`,
		},
		{
			name: "leading_brace_in_prose",
			raw:  `Note {unrelated} {"phase":"recon","assessment":"moving","avoid":[],"next":["probe"]}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ep, err := parseSupervisorEpisode(tc.raw)
			if err != nil {
				t.Fatalf("parseSupervisorEpisode failed: %v", err)
			}
			if ep.Assessment == "" {
				t.Fatalf("expected non-empty assessment, got %+v", ep)
			}
		})
	}
}

func TestSupervisorRespectsEnabledFlag(t *testing.T) {
	am := NewAutonomyManager(nil)
	_ = am.SetConfig(AutonomyConfig{Enabled: true, AutoOrchestrate: true})
	sv := NewSupervisor(&Manager{}, nil)
	sv.srv = &Server{autonomy: am}
	sv.cfg = SupervisorConfig{Enabled: false, IntervalSec: 30, MinActions: 3, MaxEvents: 10, Strategy: "steady"}

	sv.Observe(&Task{ID: "1"}, db.Activity{Kind: "tool_result", Tool: "Bash", Summary: "ok"})
	if len(sv.tasks) != 0 {
		t.Fatalf("expected Supervisor.Observe to be a no-op when cfg.Enabled=false, got %d tracked tasks", len(sv.tasks))
	}
}
