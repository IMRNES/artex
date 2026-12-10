package agent

import (
	"path/filepath"
	"slices"
	"testing"
)

// F3: naming a tool must recommend the skill that documents it. The audit found
// the nuclei catalog entry carried no skill, so a tool-based recommendation
// produced nothing and the worker's prompt block was the only path. This asserts
// the catalog link actually resolves through RecommendSkills, not that the JSON
// field is non-empty.
func TestRecommendSkillsMapsNucleiToItsSkill(t *testing.T) {
	recs := RecommendSkills("bug-bounty", nil, nil, []string{"nuclei"}, filepath.Join("..", "skills"))
	var names []string
	for _, r := range recs {
		names = append(names, r.Name)
	}
	if !slices.Contains(names, "nuclei-scan") {
		t.Fatalf("a nuclei tool recommendation must include nuclei-scan, got %v", names)
	}
	for _, r := range recs {
		if r.Name == "nuclei-scan" && r.Reason == "" {
			t.Fatalf("the recommendation must say why: %+v", r)
		}
	}
}
