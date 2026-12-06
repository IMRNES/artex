package agent

import (
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/agent/intel"
)

// SkillRecommendation describes a contextual SKILL.md playbook recommendation.
type SkillRecommendation struct {
	Name      string `json:"name"`
	Reason    string `json:"reason"`
	Available bool   `json:"available"`
	Path      string `json:"path,omitempty"`
}

// ResolveSkillsDir locates the skills directory from preferred, CWD, or executable-relative paths.
func ResolveSkillsDir(preferred string) string {
	candidates := []string{}
	if strings.TrimSpace(preferred) != "" {
		candidates = append(candidates, preferred)
	}
	candidates = append(candidates, "skills")
	if exe, err := os.Executable(); err == nil {
		exeDir := filepath.Dir(exe)
		candidates = append(candidates, filepath.Join(exeDir, "skills"), filepath.Join(exeDir, "..", "skills"))
	}
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && st.IsDir() {
			return c
		}
	}
	if strings.TrimSpace(preferred) != "" {
		return preferred
	}
	return "skills"
}

// RecommendSkills resolves relevant skill playbooks for the given mode, detected
// technologies, open ports, and tool names, checking disk availability under skillsDir.
func RecommendSkills(modeID string, tech []string, ports []int, tools []string, skillsDir string) []SkillRecommendation {
	skillsDir = ResolveSkillsDir(skillsDir)
	reasons := map[string]string{}
	add := func(name, reason string) {
		name = strings.TrimSpace(name)
		if name == "" {
			return
		}
		if _, exists := reasons[name]; !exists {
			reasons[name] = reason
		}
	}

	if mode, ok := GetEngagementMode(modeID); ok {
		for _, s := range mode.RecommendedSkills {
			add(s, "mode:"+mode.ID)
		}
	}
	for _, t := range tech {
		for _, tc := range intel.LookupTech(t) {
			for _, s := range tc.Skills {
				add(s, "tech:"+tc.Name)
			}
		}
	}
	for _, p := range ports {
		if pc, ok := intel.LookupPort(p); ok {
			for _, s := range pc.Skills {
				add(s, "port:"+pc.Service)
			}
		}
	}
	if len(tools) > 0 {
		cat := intel.ListToolCatalog()
		toolSet := map[string]bool{}
		for _, tl := range tools {
			toolSet[strings.ToLower(strings.TrimSpace(tl))] = true
		}
		for _, item := range cat {
			if item.Skill != "" && toolSet[strings.ToLower(item.Name)] {
				add(item.Skill, "tool:"+item.Name)
			}
		}
	}

	names := make([]string, 0, len(reasons))
	for k := range reasons {
		names = append(names, k)
	}
	sort.Strings(names)

	out := make([]SkillRecommendation, 0, len(names))
	for _, name := range names {
		p := filepath.Join(skillsDir, name, "SKILL.md")
		_, err := os.Stat(p)
		avail := err == nil
		rec := SkillRecommendation{
			Name:      name,
			Reason:    reasons[name],
			Available: avail,
		}
		if avail {
			rec.Path = p
		}
		out = append(out, rec)
	}
	return out
}
