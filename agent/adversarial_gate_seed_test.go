package agent

import (
	"strings"
	"testing"
)

// The adversarial gate (disprove axes, evidence-cited eliminations, anti-merge,
// zero-findings-valid) must stay in the rendered executor prompts — as a
// code-owned tail appended after any editable DB prompt body — for worker and
// pentest. The retester must stay an evidence-cited adversary.
func TestPromptSeedsCarryAdversarialGate(t *testing.T) {
	for name, render := range map[string]string{
		"worker":  workerSystem("", "", "/data", "/run", ""),
		"pentest": chatSystem("pentest", "/data", "/work"),
	} {
		tmpl := render
		for _, marker := range []string{
			"actively tried to disprove it",
			"Eliminations need evidence at the same bar as confirmations",
			"Do not merge distinct candidates",
			"Zero confirmed findings is a valid outcome",
		} {
			if !strings.Contains(tmpl, marker) {
				t.Errorf("%s rendered prompt missing adversarial-gate marker %q", name, marker)
			}
		}
	}
	for _, marker := range []string{
		"argue the opposite case",
		"cites the specific requests, responses, or controls",
	} {
		if !strings.Contains(RetesterDefaultPrompt, marker) {
			t.Errorf("retester prompt missing adversarial marker %q", marker)
		}
	}
}
