package agent

import (
	"strings"
	"testing"
)

// The block exists to stop a worker reading a scope denial as a broken network.
// Both branches must therefore say what the refusal means and who can lift it.
func TestEgressScopeBlockNamesTheScope(t *testing.T) {
	got := egressScopeBlock([]string{"app.example", "api.example"}, []string{"203.0.113.0/24"})
	for _, want := range []string{"app.example", "api.example", "203.0.113.0/24", "not an environmental block"} {
		if !strings.Contains(got, want) {
			t.Fatalf("block missing %q:\n%s", want, got)
		}
	}
}

// An empty scope is the case that actually produces the misleading 403, so it
// must render an explicit warning rather than nothing at all.
func TestEgressScopeBlockEmptyWarnsLoudly(t *testing.T) {
	got := egressScopeBlock(nil, nil)
	if got == "" {
		t.Fatal("empty scope rendered nothing; the worker would see only a bare 403")
	}
	for _, want := range []string{"NO operator-approved egress scope", "scope decision, not a network fault", "Task Scope"} {
		if !strings.Contains(got, want) {
			t.Fatalf("empty-scope block missing %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "Allowed domains") {
		t.Fatalf("empty scope must not claim an allowlist:\n%s", got)
	}
}

// Domains only, no ranges: the CIDR paragraph must not appear empty.
func TestEgressScopeBlockDomainsOnly(t *testing.T) {
	got := egressScopeBlock([]string{"app.example"}, nil)
	if strings.Contains(got, "Allowed ranges") {
		t.Fatalf("no CIDRs but rendered a ranges section:\n%s", got)
	}
	if !strings.Contains(got, "app.example") {
		t.Fatalf("missing domain:\n%s", got)
	}
}
