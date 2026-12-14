package server

import "testing"

// The supervisor model intermittently emits the next top-level key while an
// array is still open. Measured on production: 8 of the 14 post-truncation-guard
// parse failures were exactly this shape, and every one carried usable content
// that was thrown away. These cases come from real replies.
func TestParseSupervisorEpisodeRepairsStrayKeyInArray(t *testing.T) {
	cases := []struct {
		name       string
		raw        string
		wantPhase  string
		wantAvoid  int
		wantNext   int
		wantTested int
	}{
		{
			name:      "stray_next_key_after_avoid",
			raw:       `{"phase":"enum","assessment":"login surface mapped","avoid":["repeat the same wordlist","re-scan with nuclei"],"next":["test /login for SQLi"],"excluded":[],"tested":[]}`,
			wantPhase: "enum",
			wantAvoid: 2,
			wantNext:  1,
		},
		{
			name:       "stray_next_after_avoid_with_tested",
			raw:        `{"phase":"vuln_mapping","assessment":"moving","avoid":["blind retry","spinning"],"next":["parse raw.jsonl","confirm /api/users"],"excluded":["x"],"tested":["/login","/admin"]}`,
			wantPhase:  "vuln_mapping",
			wantAvoid:  2,
			wantNext:   2,
			wantTested: 2,
		},
		{
			name:      "stray_key_with_whitespace",
			raw:       `{"phase":"recon","assessment":"ok","avoid":["a","b"]  ,  "next":["c"],"excluded":[],"tested":[]}`,
			wantPhase: "recon",
			wantAvoid: 2,
			wantNext:  1,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ep, err := parseSupervisorEpisode(tc.raw)
			if err != nil {
				t.Fatalf("expected the stray-key shape to be repaired, got error: %v", err)
			}
			if ep.Phase != tc.wantPhase {
				t.Fatalf("phase = %q, want %q", ep.Phase, tc.wantPhase)
			}
			if len(ep.Avoid) != tc.wantAvoid {
				t.Fatalf("avoid = %v, want %d entries", ep.Avoid, tc.wantAvoid)
			}
			if len(ep.Next) != tc.wantNext {
				t.Fatalf("next = %v, want %d entries", ep.Next, tc.wantNext)
			}
			if len(ep.Tested) != tc.wantTested {
				t.Fatalf("tested = %v, want %d entries", ep.Tested, tc.wantTested)
			}
		})
	}
}

// The repair must never touch a reply that already parses: it is consulted only
// after strict decoding fails. A key inside an array is only a stray key when it
// is followed by ':'; a plain string element must be left alone.
func TestParseSupervisorEpisodeLeavesValidArraysAlone(t *testing.T) {
	raw := `{"phase":"enum","assessment":"ok: all good","avoid":["a: b","c"],"next":["d"],"excluded":[],"tested":[]}`
	ep, err := parseSupervisorEpisode(raw)
	if err != nil {
		t.Fatalf("valid reply failed to parse: %v", err)
	}
	if len(ep.Avoid) != 2 || ep.Avoid[0] != "a: b" {
		t.Fatalf("avoid = %v, want the original two entries with the colon kept", ep.Avoid)
	}
}

func TestRepairStrayKeyInArrayIsIdentityOnValidJSON(t *testing.T) {
	valid := []string{
		`{"phase":"enum","assessment":"ok","avoid":[],"next":["step"],"excluded":[],"tested":[]}`,
		`{"a":[1,2,3],"b":{"c":[4]}}`,
		`{"text":"a ] b } c [ d","arr":["x:y"]}`,
		`{"nested":[{"k":"v"},{"k2":"v2"}]}`,
	}
	for _, s := range valid {
		if got := repairStrayKeyInArray(s); got != s {
			t.Fatalf("repair changed valid JSON:\n in: %s\nout: %s", s, got)
		}
	}
}
