package agent

import "strings"
import "testing"

// The finding quality gates (attacker-goal proof standard, measured impact,
// proof basis, bounded testing) must stay in the executor agents' rendered
// prompts — as a code-owned tail appended after any editable DB prompt body,
// so they cannot be removed by editing the prompt in the UI.
// Methodology adapted from VulnHunter (Apache-2.0) and
// bug-bounty-hunting-prompts (MIT).
func TestPromptSeedsCarryFindingQualityGates(t *testing.T) {
	for name, render := range map[string]string{
		"worker":  workerSystem("", "", "/data", "/run", ""),
		"pentest": chatSystem("pentest", "/data", "/work"),
	} {
		tmpl := render
		for _, marker := range []string{
			"attacker's goal achieved end to end",
			"a number with its denominator",
			"State the proof basis",
			"at most three non-owned objects",
			"Operator handoff on environmental blocks",
		} {
			if !strings.Contains(tmpl, marker) {
				t.Errorf("%s rendered prompt missing quality-gate marker %q", name, marker)
			}
		}
	}
	for _, marker := range []string{
		"## Measured impact",
		"denominator",
		"claim, not a measurement",
	} {
		if !strings.Contains(ReporterDefaultPrompt, marker) {
			t.Errorf("reporter prompt missing measured-impact marker %q", marker)
		}
	}
}
