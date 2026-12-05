package server

import (
	"testing"

	"github.com/Autumn-27/artex/cvss"
)

// The production answers that were marked "review output could not be parsed",
// replayed through the parser and the scorer: the point of the fix is that these
// records get a severity instead of sitting unreviewed.

func TestParseReviewVerdictScoresProductionAnswers(t *testing.T) {
	cases := []struct {
		name     string
		text     string
		severity string
	}{
		{
			// finding 337
			name: "finding 337 catalog exposure",
			text: "read: partial. unauthenticated access to catalog data (87 buildings, 50 rooms) only; no secrets keys, no user data, no database dump.\n\nwrite: false. read-only endpoints, no modification capability shown.\ndown: false\ncross: false\nav: N\nac: L\npr: N\nui: N\ns: U\nc: L\ni: N\na: N\ndubious: false",
			// CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N = 5.3 medium
			severity: "medium",
		},
		{
			// finding 327
			name:     "finding 327 path traversal",
			text:     "read:partial   write:false   down:false   cross:false    av:N   ac:L   pr:N   ui:N   s:U   c:L   i:N   a:N   dubious:false    Path traversal collapse bypasses per-building authorization.",
			severity: "medium",
		},
		{
			// finding 323
			name: "finding 323 reflected xss",
			text: "read: partial   write: false   down: false   cross: false    av: N   ac: L   pr: N   ui: R   s: U   c: L   i: N   a: N   dubious: false    Email reflected unsanitized into single-quoted HTML attribute",
			// AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N = 4.3 medium
			severity: "medium",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v, ok := parseReviewVerdict(tc.text)
			if !ok {
				t.Fatal("production answer was rejected")
			}
			m := cvss.Metrics{Av: v.Av, Ac: v.Ac, Pr: v.Pr, Ui: v.Ui, S: v.S, C: v.C, I: v.I, A: v.A}
			if !m.Valid() {
				t.Fatalf("metrics are not a valid CVSS vector: %+v", m)
			}
			if got := cvss.SeverityForCvss(cvss.BaseScore(m)); got != tc.severity {
				t.Errorf("severity = %q, want %q (vector %s)", got, tc.severity, m.Vector())
			}
		})
	}
}
