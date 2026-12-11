package mcphttp

import "testing"

func TestIsReadOnlyMCPToolName(t *testing.T) {
	for _, ro := range []string{"browser_snapshot", "browser_get_content", "browser_network_requests", "list_assets", "get_finding_traffic", "search_docs"} {
		if !isReadOnlyMCPToolName(ro) {
			t.Errorf("expected %q to be read-only / concurrency-safe", ro)
		}
	}
	for _, rw := range []string{"browser_click", "browser_navigate", "browser_type", "session_create"} {
		if isReadOnlyMCPToolName(rw) {
			t.Errorf("expected %q not to be read-only", rw)
		}
	}
}
