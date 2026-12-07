package server

import "testing"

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
