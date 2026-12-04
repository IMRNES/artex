package agent

import "strings"
import "testing"

// The operator-handoff discipline must stay in the executor agents' rendered
// prompts: environmental failures stop the retry loop and become one
// copy-pastable ask_operator command. The block lives as a code-owned tail
// (findingGateTail), so it is checked on the rendered worker/pentest prompts,
// not on the editable default seeds.
func TestPromptSeedsCarryOperatorHandoff(t *testing.T) {
	for name, render := range map[string]string{
		"worker":  workerSystem("", "", "/data", "/run", ""),
		"pentest": chatSystem("pentest", "/data", "/work"),
	} {
		tmpl := render
		for _, marker := range []string{
			"Operator handoff on environmental blocks",
			"one line, copy-pastable",
			"never batch",
		} {
			if !strings.Contains(tmpl, marker) {
				t.Errorf("%s rendered prompt missing operator-handoff marker %q", name, marker)
			}
		}
	}
}
