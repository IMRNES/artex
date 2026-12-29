package server

import (
	"context"
	"encoding/json"
	"fmt"
	"iter"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// supervisorPanelProvider answers every supervisor call with an episode derived
// from the "Strategy: <name>" line of the prompt, and can block inside Stream so
// the test can prove the five supervisors run concurrently.
type supervisorPanelProvider struct {
	mu      sync.Mutex
	calls   map[string]int
	barrier chan struct{}
	arrived int
}

func (p *supervisorPanelProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		lane := "steady"
		if len(req.Messages) > 0 {
			for _, line := range strings.Split(req.Messages[0].Text(), "\n") {
				if strings.HasPrefix(line, "Strategy: ") {
					lane = strings.TrimSpace(strings.TrimPrefix(line, "Strategy: "))
					break
				}
			}
		}
		p.mu.Lock()
		if p.calls == nil {
			p.calls = map[string]int{}
		}
		p.calls[lane]++
		// Arrival counting is measured against the barrier capacity (the number
		// of supervisors expected to run together), not by copying a fixed count.
		expected := 0
		if p.barrier != nil {
			expected = cap(p.barrier)
			p.arrived++
			if p.arrived == expected {
				close(p.barrier)
			}
		}
		p.mu.Unlock()
		if expected > 0 {
			select {
			case <-p.barrier:
			case <-ctx.Done():
				yield(llm.StreamEvent{}, ctx.Err())
				return
			}
		}
		ep := map[string]any{
			"phase":      "enum",
			"assessment": lane + " supervisor: progress is healthy",
			"avoid":      []string{"repeat the login wordlist"},
			"next":       []string{"probe /api/users/" + lane},
		}
		switch lane {
		case "steady", "validation", "offensive":
			// Three of five lenses converge on the same next step and emphasis.
			ep["next"] = []string{"validate /api/users IDOR"}
			ep["recommended_strategy"] = "validation"
		}
		body, _ := json.Marshal(ep)
		yield(llm.StreamEvent{Type: llm.SEMessageStart}, nil)
		yield(llm.StreamEvent{Type: llm.SETextDelta, Text: string(body)}, nil)
		yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func (p *supervisorPanelProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return accumulateStreamForTest(ctx, p.Stream, req)
}

// The default configuration runs the five strategy supervisors TOGETHER: one
// Observe batch makes every lane launch concurrently, each with its own LLM call
// and its own lens, and the merged verdict carries consensus + attribution.
func TestSupervisorPanelRunsAllFiveLanesConcurrently(t *testing.T) {
	// The provider rendezvous: every lane must be inside Stream before any
	// proceeds (the barrier is a channel with room for the panel; the provider
	// closes it when the Nth supervisor arrives). A sequential implementation
	// blocks forever at the first call and the test times out.
	prov := &supervisorPanelProvider{calls: map[string]int{}, barrier: make(chan struct{}, len(supervisorStrategyOrder))}
	srv := &Server{m: &Manager{}, provByProfile: map[int64]*provEntry{1: {prov: prov, cfg: agent.Config{MaxTokens: 2048}}}}
	sv := &Supervisor{m: &Manager{}, srv: srv}
	cfg := defaultSupervisorConfig()
	lanes := cfg.strategyLanes()
	if !reflect.DeepEqual(lanes, supervisorStrategyOrder) {
		t.Fatalf("default lanes = %v, want the five-supervisor panel %v", lanes, supervisorStrategyOrder)
	}

	done := make(chan []supervisorLaneResult, 1)
	go func() {
		done <- sv.runLaneBatch(&Task{ID: "7"}, []db.Activity{{Worker: "w#1", Kind: "tool_result", Summary: "ok"}}, supervisorTask{}, cfg, lanes, prov, 2048)
	}()
	var results []supervisorLaneResult
	select {
	case results = <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("five supervisors did not run concurrently: the batch blocked waiting for the lanes")
	}
	if len(results) != 5 {
		t.Fatalf("results = %d, want 5", len(results))
	}
	for i, r := range results {
		if r.Strategy != supervisorStrategyOrder[i] {
			t.Fatalf("result %d strategy = %q, want %q", i, r.Strategy, supervisorStrategyOrder[i])
		}
		if r.Err != nil {
			t.Fatalf("lane %s failed: %v", r.Strategy, r.Err)
		}
		if !strings.Contains(r.Episode.Assessment, r.Strategy) {
			t.Fatalf("lane %s got another lane's answer: %q", r.Strategy, r.Episode.Assessment)
		}
	}
	prov.mu.Lock()
	defer prov.mu.Unlock()
	for _, lane := range supervisorStrategyOrder {
		if prov.calls[lane] != 1 {
			t.Fatalf("lane %s called the LLM %d times, want 1", lane, prov.calls[lane])
		}
	}

	merged := mergeSupervisorLaneResults(results)
	if merged.LaneCount != 5 {
		t.Fatalf("LaneCount = %d, want 5", merged.LaneCount)
	}
	if merged.Episode.Phase != "enum" {
		t.Fatalf("phase = %q, want enum", merged.Episode.Phase)
	}
	if merged.Episode.RecommendedStrategy != "validation" || merged.RecommendedVotes != 3 {
		t.Fatalf("strategy emphasis = %q (%d votes), want validation (3)", merged.Episode.RecommendedStrategy, merged.RecommendedVotes)
	}
	// The shared next step must be a consensus item and sort first.
	if len(merged.Episode.Next) == 0 || !strings.HasPrefix(merged.Episode.Next[0], "[consensus 3/5: steady, validation, offensive] ") {
		t.Fatalf("next = %v, want the consensus item first", merged.Episode.Next)
	}
	if !strings.HasSuffix(merged.Episode.Next[0], "validate /api/users IDOR") {
		t.Fatalf("consensus next item = %q", merged.Episode.Next[0])
	}
	// Single-lens advice is attributed, not dropped.
	foundStealth := false
	for _, item := range merged.Episode.Next {
		if item == "[stealth] probe /api/users/stealth" {
			foundStealth = true
		}
	}
	if !foundStealth {
		t.Fatalf("single-lens advice lost its attribution: %v", merged.Episode.Next)
	}
	hints := buildSupervisorHints(merged)
	wantEmphasis := "[supervisor] strategy emphasis consensus: validation (recommended by 3/5 supervisors)"
	foundEmphasis := false
	for _, h := range hints {
		if h == wantEmphasis {
			foundEmphasis = true
		}
	}
	if !foundEmphasis {
		t.Fatalf("hints = %v, want %q", hints, wantEmphasis)
	}
}

func TestSupervisorPanelConfigNormalizesStrategies(t *testing.T) {
	cases := []struct {
		name       string
		cfg        SupervisorConfig
		wantLanes  []string
		wantLegacy string
	}{
		{
			name:       "empty_defaults_to_full_panel",
			cfg:        SupervisorConfig{},
			wantLanes:  supervisorStrategyOrder,
			wantLegacy: "all",
		},
		{
			name:       "legacy_all",
			cfg:        SupervisorConfig{Strategy: "all"},
			wantLanes:  supervisorStrategyOrder,
			wantLegacy: "all",
		},
		{
			name:       "legacy_single_choice",
			cfg:        SupervisorConfig{Strategy: "offensive"},
			wantLanes:  []string{"offensive"},
			wantLegacy: "offensive",
		},
		{
			name:       "explicit_subset_deduped_canonical",
			cfg:        SupervisorConfig{Strategies: []string{"validation", "bogus", "steady", "validation", "STEADY"}},
			wantLanes:  []string{"steady", "validation"},
			wantLegacy: "steady,validation",
		},
		{
			name:       "strategies_win_over_legacy",
			cfg:        SupervisorConfig{Strategy: "offensive", Strategies: []string{"stealth"}},
			wantLanes:  []string{"stealth"},
			wantLegacy: "stealth",
		},
		{
			name:       "legacy_cleanup_kept",
			cfg:        SupervisorConfig{Strategy: "cleanup"},
			wantLanes:  []string{"cleanup"},
			wantLegacy: "cleanup",
		},
		{
			name:       "invalid_only_falls_back_to_legacy_panel",
			cfg:        SupervisorConfig{Strategies: []string{"nonsense"}},
			wantLanes:  supervisorStrategyOrder,
			wantLegacy: "all",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := tc.cfg
			cfg.clamp()
			if !reflect.DeepEqual(cfg.Strategies, tc.wantLanes) {
				t.Fatalf("lanes = %v, want %v", cfg.Strategies, tc.wantLanes)
			}
			if cfg.Strategy != tc.wantLegacy {
				t.Fatalf("legacy strategy field = %q, want %q", cfg.Strategy, tc.wantLegacy)
			}
		})
	}
}

// Cleanup tasks run the dedicated cleanup supervisor only; a per-task strategy
// emphasis adds its lens to the panel instead of replacing it.
func TestSupervisorPanelLanesForTask(t *testing.T) {
	cfg := defaultSupervisorConfig()
	if got := cfg.lanesForTask(true, ""); !reflect.DeepEqual(got, []string{"cleanup"}) {
		t.Fatalf("cleanup lanes = %v, want [cleanup]", got)
	}
	if got := cfg.lanesForTask(false, "offensive"); !reflect.DeepEqual(got, supervisorStrategyOrder) {
		t.Fatalf("override already in panel must not duplicate: %v", got)
	}
	cfg.Strategies = []string{"steady", "validation"}
	got := cfg.lanesForTask(false, "offensive")
	want := []string{"offensive", "steady", "validation"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("override outside panel = %v, want %v", got, want)
	}
	if got := cfg.lanesForTask(false, "cleanup"); !reflect.DeepEqual(got, []string{"steady", "validation"}) {
		t.Fatalf("cleanup override must not leak into a normal task: %v", got)
	}
}

// Observe launches every configured lane in the same batch (all five by default)
// and only the configured lane when a single legacy strategy is chosen.
func TestSupervisorPanelObserveLaunchesAllConfiguredLanes(t *testing.T) {
	t.Run("five_lanes_together", func(t *testing.T) {
		sv := NewSupervisor(&Manager{}, nil)
		sv.cfg = defaultSupervisorConfig()
		sv.cfg.Enabled = true
		sv.cfg.MinActions = 2
		sv.cfg.IntervalSec = 30
		for i := 0; i < 2; i++ {
			sv.Observe(&Task{ID: "11"}, db.Activity{Kind: "tool_result", Tool: "Bash", Summary: "ok"})
		}
		statuses := sv.TaskStatuses()
		if len(statuses) != 1 {
			t.Fatalf("tracked tasks = %d, want 1", len(statuses))
		}
		if len(statuses[0].Supervisors) != 5 {
			t.Fatalf("lanes = %d, want 5: %+v", len(statuses[0].Supervisors), statuses[0].Supervisors)
		}
		for _, ls := range statuses[0].Supervisors {
			if ls.LastRunUnix == 0 {
				t.Fatalf("lane %s did not launch in the batch: %+v", ls.Strategy, ls)
			}
			if ls.SinceLast != 0 {
				t.Fatalf("lane %s counter not reset on launch: %+v", ls.Strategy, ls)
			}
		}
	})
	t.Run("legacy_single_strategy", func(t *testing.T) {
		sv := NewSupervisor(&Manager{}, nil)
		sv.cfg = defaultSupervisorConfig()
		sv.cfg.Enabled = true
		sv.cfg.Strategies = nil
		sv.cfg.Strategy = "validation"
		sv.cfg.MinActions = 2
		sv.cfg.IntervalSec = 30
		for i := 0; i < 2; i++ {
			sv.Observe(&Task{ID: "12"}, db.Activity{Kind: "tool_result", Tool: "Bash", Summary: "ok"})
		}
		statuses := sv.TaskStatuses()
		if len(statuses) != 1 || len(statuses[0].Supervisors) != 1 {
			t.Fatalf("single legacy strategy must launch one lane: %+v", statuses)
		}
		if statuses[0].Supervisors[0].Strategy != "validation" || statuses[0].Supervisors[0].LastRunUnix == 0 {
			t.Fatalf("lane = %+v, want launched validation", statuses[0].Supervisors[0])
		}
	})
	t.Run("task_override_adds_lens", func(t *testing.T) {
		am := NewAutonomyManager(nil)
		if err := am.SetConfig(AutonomyConfig{Enabled: true, AutoOrchestrate: true}); err != nil {
			t.Fatal(err)
		}
		am.SetTaskStrategy("13", "offensive")
		sv := NewSupervisor(&Manager{}, nil)
		sv.srv = &Server{autonomy: am}
		sv.cfg = defaultSupervisorConfig()
		sv.cfg.Enabled = true
		sv.cfg.Strategies = []string{"steady", "validation"}
		sv.cfg.MinActions = 2
		sv.cfg.IntervalSec = 30
		for i := 0; i < 2; i++ {
			sv.Observe(&Task{ID: "13"}, db.Activity{Kind: "tool_result", Tool: "Bash", Summary: "ok"})
		}
		statuses := sv.TaskStatuses()
		if len(statuses) != 1 {
			t.Fatalf("tracked = %d", len(statuses))
		}
		launched := map[string]bool{}
		for _, ls := range statuses[0].Supervisors {
			if ls.LastRunUnix != 0 {
				launched[ls.Strategy] = true
			}
		}
		if !launched["offensive"] || !launched["steady"] || !launched["validation"] {
			t.Fatalf("launched = %v, want offensive added to steady/validation", launched)
		}
	})
}

// mergeSupervisorLaneResults: identical advice merges into a consensus item
// (case/punctuation-insensitive), single-lane advice keeps its attribution,
// consensus sorts first, the phase is the majority vote (failed lanes do not
// vote), a strategy emphasis needs at least two supervisors, and every list is
// capped so five supervisors cannot flood the planner context.
func TestSupervisorPanelMergeConsensusAttributionAndCaps(t *testing.T) {
	results := []supervisorLaneResult{
		{Strategy: "steady", Episode: supervisorEpisode{
			Phase: "enum", Assessment: "steady ok",
			Avoid: []string{"Repeat the login wordlist", "retry dns"},
			Next:  []string{"validate /api/users"},
		}},
		{Strategy: "validation", Episode: supervisorEpisode{
			Phase: "enum", Assessment: "validation ok",
			Avoid:               []string{"repeat the login wordlist."},
			Next:                []string{"validate /api/users"},
			RecommendedStrategy: "validation",
		}},
		{Strategy: "offensive", Episode: supervisorEpisode{
			Phase: "exploitation", Assessment: "offensive ok",
			Next: []string{"chain the RCE"}, RecommendedStrategy: "validation",
		}},
		{Strategy: "stealth", Err: fmt.Errorf("timeout")},
	}
	merged := mergeSupervisorLaneResults(results)
	if merged.LaneCount != 3 {
		t.Fatalf("LaneCount = %d, want 3 successful lanes", merged.LaneCount)
	}
	if merged.Episode.Phase != "enum" {
		t.Fatalf("phase = %q, want majority enum", merged.Episode.Phase)
	}
	if merged.Episode.RecommendedStrategy != "validation" || merged.RecommendedVotes != 2 {
		t.Fatalf("emphasis = %q/%d, want validation/2", merged.Episode.RecommendedStrategy, merged.RecommendedVotes)
	}
	if len(merged.Episode.Avoid) != 2 {
		t.Fatalf("avoid = %v, want the duplicate collapsed", merged.Episode.Avoid)
	}
	if merged.Episode.Avoid[0] != "[consensus 2/3: steady, validation] Repeat the login wordlist" {
		t.Fatalf("avoid[0] = %q", merged.Episode.Avoid[0])
	}
	if merged.Episode.Avoid[1] != "[steady] retry dns" {
		t.Fatalf("avoid[1] = %q", merged.Episode.Avoid[1])
	}
	if len(merged.Episode.Next) != 2 || !strings.HasPrefix(merged.Episode.Next[0], "[consensus 2/3: steady, validation] ") || merged.Episode.Next[1] != "[offensive] chain the RCE" {
		t.Fatalf("next = %v", merged.Episode.Next)
	}

	// A single recommendation is not adopted: one supervisor is not a consensus.
	single := mergeSupervisorLaneResults([]supervisorLaneResult{
		{Strategy: "steady", Episode: supervisorEpisode{Assessment: "a", RecommendedStrategy: "offensive"}},
		{Strategy: "stealth", Episode: supervisorEpisode{Assessment: "b"}},
	})
	if single.Episode.RecommendedStrategy != "" || single.RecommendedVotes != 0 {
		t.Fatalf("single-vote emphasis adopted: %q/%d", single.Episode.RecommendedStrategy, single.RecommendedVotes)
	}

	// Caps: 20 next items across the lanes must shrink to supervisorListCap.
	var flood []supervisorLaneResult
	for _, lane := range supervisorStrategyOrder {
		ep := supervisorEpisode{Assessment: lane}
		for i := 0; i < 4; i++ {
			ep.Next = append(ep.Next, fmt.Sprintf("%s step %d", lane, i))
		}
		flood = append(flood, supervisorLaneResult{Strategy: lane, Episode: ep})
	}
	capped := mergeSupervisorLaneResults(flood)
	if len(capped.Episode.Next) != supervisorListCap {
		t.Fatalf("capped next = %d items, want %d", len(capped.Episode.Next), supervisorListCap)
	}
}

// The config endpoint exposes the five-supervisor panel: the strategy order, the
// default set, and the normalized strategies on the config itself.
func TestSupervisorPanelConfigEndpointExposesStrategies(t *testing.T) {
	sv := NewSupervisor(&Manager{}, nil)
	s := &Server{m: &Manager{}, supervisor: sv}
	rec := httptest.NewRecorder()
	s.supervisorGetConfig(rec, httptest.NewRequest("GET", "/api/supervisor/config", nil))
	body := rec.Body.String()
	if rec.Code != 200 {
		t.Fatalf("status = %d body=%s", rec.Code, body)
	}
	for _, want := range []string{
		`"strategy_order":["steady","validation","offensive","stealth","guarded"]`,
		`"default_strategies":["steady","validation","offensive","stealth","guarded"]`,
		`"strategies":["steady","validation","offensive","stealth","guarded"]`,
		`"strategy":"all"`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("config payload missing %s: %s", want, body)
		}
	}
}
