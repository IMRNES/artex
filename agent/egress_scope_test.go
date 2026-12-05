package agent

import (
	"strings"
	"testing"
)

// Full-auto mode removed the task egress scope: the proxy dials every host, so
// there is no allowlist for the prompt to describe and no refusal for a worker
// to misread. The block must therefore render nothing rather than a stale list
// of hosts, which would tell a worker that a reachable target is out of scope.
func TestEgressScopeBlockRendersNothingInFullAuto(t *testing.T) {
	cases := map[string]struct{ domains, cidrs []string }{
		"both":        {[]string{"app.example", "api.example"}, []string{"203.0.113.0/24"}},
		"empty":       {nil, nil},
		"domains":     {[]string{"app.example"}, nil},
		"ranges only": {nil, []string{"203.0.113.0/24"}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if got := egressScopeBlock(c.domains, c.cidrs); got != "" {
				t.Fatalf("egressScopeBlock(%q, %q) = %q, want nothing: full-auto restricts no host",
					c.domains, c.cidrs, got)
			}
		})
	}
}

// The block is appended to the worker's system prompt. A stale scope paragraph
// there is worse than none: it is the text that made a worker report a reachable
// target as blocked, so no scope vocabulary may survive into the prompt.
func TestEgressScopeBlockKeepsScopeVocabularyOut(t *testing.T) {
	got := egressScopeBlock([]string{"app.example"}, []string{"203.0.113.0/24"})
	for _, unwanted := range []string{
		"Allowed domains", "Allowed ranges", "egress scope", "Task Scope",
		"not an environmental block", "403",
	} {
		if strings.Contains(got, unwanted) {
			t.Fatalf("block still contains %q:\n%s", unwanted, got)
		}
	}
}
