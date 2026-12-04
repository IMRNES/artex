package agent

// egressScopeBlock renders the hosts and ranges the sandbox egress proxy will
// actually dial for this task. Full-auto mode: nothing is restricted, so it
// reports no restrictions.
func egressScopeBlock(domains, cidrs []string) string {
	return ""
}
