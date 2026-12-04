package agent

import (
	"strings"
)

// egressScopeBlock renders the hosts and ranges the sandbox egress proxy will
// actually dial for this task, so the worker can tell "the target is out of
// scope" from "the network is broken".
//
// The proxy is deny-by-default and only honours task_scope rows an operator
// approved, while the worker's own resolver is empty by design (it must resolve
// through the proxy). Without this block both failure modes look identical to a
// worker: a bare CONNECT 403 that curl reports as "tunnel failed", next to a DNS
// error that reads like a temporary outage. Workers then conclude the platform
// cannot reach the target and hand the operator a probe command, which is the
// one handoff that cannot help — the operator's network is not the worker's.
//
// Empty scope renders an explicit warning rather than nothing: an empty list is
// exactly the case that produces the misleading 403.
func egressScopeBlock(domains, cidrs []string) string {
	var b strings.Builder
	b.WriteString("\n\n[Sandbox egress scope (what the platform's proxy will actually dial for this task)]:")
	if len(domains) == 0 && len(cidrs) == 0 {
		b.WriteString("\nThis task has NO operator-approved egress scope. Every connection the sandbox makes — including to hosts named in your intent — is refused by the platform proxy before DNS, and your resolver is intentionally empty so direct lookups fail too.")
		b.WriteString("\nThat refusal is a scope decision, not a network fault. Do not report the target as unreachable, and do not hand the operator a probe command: ask the operator, once, to approve the exact host in Task Scope, and say that this platform's proxy refused the connection.")
		return b.String()
	}
	if len(domains) > 0 {
		b.WriteString("\nAllowed domains (the proxy dials these, and their subdomains):\n")
		for _, d := range domains {
			b.WriteString("- " + d + "\n")
		}
	}
	if len(cidrs) > 0 {
		b.WriteString("\nAllowed ranges (literal IP targets only; a domain is allowed only if it resolves into one of these):\n")
		for _, c := range cidrs {
			b.WriteString("- " + c + "\n")
		}
	}
	b.WriteString("\nA host outside this list is refused by the platform proxy with a 403 that says the domain is not in task scope. That is not an environmental block and not a target defense: the operator can approve the host, so ask for it instead of reporting the target as unreachable or trying another route. Do not use an in-scope host to reach an out-of-scope one.")
	return b.String()
}
