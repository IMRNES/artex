package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/agent/intel"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmrec"
)

// PlanCritique is the output of an adversarial plan critique pass.
type PlanCritique struct {
	Summary            string   `json:"summary"`
	PruneDirections    []string `json:"prune_directions,omitempty"`
	PriorityChains     []string `json:"priority_chains,omitempty"`
	BlindSpots         []string `json:"blind_spots,omitempty"`
	RecommendedIntents []string `json:"recommended_intents,omitempty"`
	UsedLLM            bool     `json:"used_llm"`
}

const critiqueSystemPrompt = `You are an adversarial red-team plan critic for ARTEX.
Combine two perspectives:
1. Skeptic/Noise-Cutter: identify duplicate, stagnant, or low-value directions to prune.
2. Attack-Path Strategist: prioritize high-impact verification chains and blind spots on open goals.

Output strictly ONE JSON object (no markdown fence):
{
  "summary": "1-2 sentence synthesis",
  "prune_directions": ["short description of redundant/stagnant work to stop"],
  "priority_chains": ["high-value attack chain to pursue next"],
  "blind_spots": ["untested surface or open goal gap"],
  "recommended_intents": ["1-2 concrete non-duplicate worker intents"]
}`

// structuralCritiqueTaskPlan performs a fast, deterministic, zero-LLM critique.
func structuralCritiqueTaskPlan(t *Task) (PlanCritique, []string) {
	var c PlanCritique
	if t == nil || t.Store == nil {
		return c, nil
	}
	intents, _ := t.Store.ListByKind(db.KindIntent, 60)
	goals, _ := t.Store.ListByKind(db.KindGoal, 20)
	findings, _ := t.Store.ListByKind(db.KindFinding, 30)

	seenSummary := map[string]int{}
	activeIntents := 0
	for _, in := range intents {
		if in.State == "open" || in.State == "running" {
			activeIntents++
		}
		var p map[string]any
		_ = json.Unmarshal(in.Payload, &p)
		if sum, _ := p["summary"].(string); strings.TrimSpace(sum) != "" {
			key := strings.ToLower(strings.TrimSpace(sum))
			if len(key) > 64 {
				key = key[:64]
			}
			seenSummary[key]++
			if seenSummary[key] == 2 {
				c.PruneDirections = append(c.PruneDirections, "Duplicate/repeated direction: "+clipText(sum, 100))
			}
		}
	}

	var openGoals []string
	for _, g := range goals {
		if g.State == "open" {
			openGoals = append(openGoals, clipText(string(g.Payload), 140))
		}
	}
	if len(openGoals) > 0 && activeIntents == 0 {
		c.BlindSpots = append(c.BlindSpots, fmt.Sprintf("%d open goal(s) have 0 active/queued intents", len(openGoals)))
	}

	for _, f := range findings {
		for _, ch := range intel.MatchAttackChains(string(f.Payload)) {
			entry := ch.Name + " (" + ch.Severity + ")"
			if !containsString(c.PriorityChains, entry) {
				c.PriorityChains = append(c.PriorityChains, entry)
			}
			if len(c.PriorityChains) >= 4 {
				break
			}
		}
	}

	if len(c.PriorityChains) > 0 {
		c.RecommendedIntents = append(c.RecommendedIntents, "Verify matched attack chain: "+c.PriorityChains[0])
	}
	c.Summary = fmt.Sprintf("Structural critique: %d open goal(s), %d active intent(s), %d priority chain(s), %d duplicate warning(s).",
		len(openGoals), activeIntents, len(c.PriorityChains), len(c.PruneDirections))
	return c, openGoals
}

// CritiqueTaskPlan evaluates a task's current graph, findings, and open goals.
func (s *Server) CritiqueTaskPlan(ctx context.Context, t *Task) (PlanCritique, error) {
	if t == nil || t.Store == nil {
		return PlanCritique{}, fmt.Errorf("task store unavailable")
	}
	c, openGoals := structuralCritiqueTaskPlan(t)

	var sb strings.Builder
	fmt.Fprintf(&sb, "Task #%s: %s\nGoal: %s\n%s\n", t.ID, t.Description, t.Goal, c.Summary)
	if len(openGoals) > 0 {
		sb.WriteString("\nOpen goals:\n")
		for _, g := range openGoals {
			sb.WriteString("- " + g + "\n")
		}
	}
	if len(c.PriorityChains) > 0 {
		sb.WriteString("\nMatched attack chains:\n")
		for _, ch := range c.PriorityChains {
			sb.WriteString("- " + ch + "\n")
		}
	}
	if len(c.PruneDirections) > 0 {
		sb.WriteString("\nDuplicate warnings:\n")
		for _, p := range c.PruneDirections {
			sb.WriteString("- " + p + "\n")
		}
	}

	lctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	lctx = llmrec.WithWorker(lctx, "autonomy")
	text, err := s.llmGenerate(lctx, s.autonomyProfileID(), critiqueSystemPrompt, sb.String(), 2048)
	if err == nil {
		if parsed, ok := parsePlanCritique(text); ok {
			parsed.UsedLLM = true
			return parsed, nil
		}
	}
	return c, nil
}

func parsePlanCritique(text string) (PlanCritique, bool) {
	var c PlanCritique
	s := strings.TrimSpace(stripCodeFence(text))
	if i := strings.Index(s, "{"); i >= 0 {
		if j := strings.LastIndex(s, "}"); j > i {
			s = s[i : j+1]
		}
	}
	if err := json.Unmarshal([]byte(s), &c); err != nil {
		return PlanCritique{}, false
	}
	if strings.TrimSpace(c.Summary) == "" {
		return PlanCritique{}, false
	}
	return c, true
}

func containsString(list []string, target string) bool {
	for _, x := range list {
		if x == target {
			return true
		}
	}
	return false
}

func (s *Server) autonomyModesHandler(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, map[string]any{"modes": agent.ListEngagementModes()})
}

func (s *Server) nativeToolCatalogHandler(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	items := intel.SearchToolCatalog(q.Get("phase"), q.Get("category"), q.Get("mode"), q.Get("q"))
	writeJSON(w, 200, map[string]any{
		"count": len(items),
		"tools": items,
	})
}

func (s *Server) critiqueTaskHandler(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok || t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	var req struct {
		Apply bool `json:"apply"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)

	crit, err := s.CritiqueTaskPlan(r.Context(), t)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if req.Apply {
		var lines []string
		lines = append(lines, "[adversarial plan critique] "+crit.Summary)
		if len(crit.PriorityChains) > 0 {
			lines = append(lines, "Priority chains: "+strings.Join(crit.PriorityChains, "; "))
		}
		if len(crit.PruneDirections) > 0 {
			lines = append(lines, "Prune/avoid: "+strings.Join(crit.PruneDirections, "; "))
		}
		if len(crit.RecommendedIntents) > 0 {
			lines = append(lines, "Next intents: "+strings.Join(crit.RecommendedIntents, "; "))
		}
		t.NotifyHint("autonomy", lines)
		if s.autonomy != nil {
			s.autonomy.RecordDecision(AutonomyDecision{
				Kind:      "critique",
				TaskID:    t.ID,
				Action:    "plan_critique",
				Summary:   crit.Summary,
				Rationale: strings.Join(crit.PriorityChains, "; "),
			})
		}
	}
	writeJSON(w, 200, map[string]any{"critique": crit})
}
