package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

func TestAutonomyConfigDefaultsClampAndActive(t *testing.T) {
	am := NewAutonomyManager(nil)
	cfg := am.GetConfig()
	if cfg.Enabled {
		t.Fatal("autonomy must default to disabled")
	}
	if am.Active("setup") || am.Active("approve") || am.Active("post_finding") || am.Active("orchestrate") {
		t.Fatal("layers must report inactive when master switch is off")
	}

	if err := am.SetConfig(AutonomyConfig{
		Enabled:               true,
		AutoSetup:             true,
		AutoApprove:           false,
		AutoPostFinding:       true,
		AutoOrchestrate:       false,
		ProfileID:             -5,
		MaxAutoDeepenPerTask:  999,
		MaxAutoRetestPerTask:  0,
		MaxAutoChildren:       -1,
		MaxOrchestrationDepth: 99,
	}); err != nil {
		t.Fatalf("SetConfig failed: %v", err)
	}
	got := am.GetConfig()
	if got.ProfileID != 0 {
		t.Fatalf("expected ProfileID clamped to 0, got %d", got.ProfileID)
	}
	if got.MaxAutoDeepenPerTask != 20 {
		t.Fatalf("expected MaxAutoDeepenPerTask clamped to 20, got %d", got.MaxAutoDeepenPerTask)
	}
	if got.MaxAutoRetestPerTask != 5 {
		t.Fatalf("expected default MaxAutoRetestPerTask=5, got %d", got.MaxAutoRetestPerTask)
	}
	if got.MaxAutoChildren != 0 {
		t.Fatalf("expected MaxAutoChildren clamped to 0, got %d", got.MaxAutoChildren)
	}
	if got.MaxOrchestrationDepth != 4 {
		t.Fatalf("expected MaxOrchestrationDepth clamped to 4, got %d", got.MaxOrchestrationDepth)
	}
	if !am.Active("setup") || am.Active("approve") || !am.Active("post_finding") || am.Active("orchestrate") {
		t.Fatalf("unexpected Active layer states: setup=%v approve=%v post=%v orch=%v",
			am.Active("setup"), am.Active("approve"), am.Active("post_finding"), am.Active("orchestrate"))
	}
}

func TestAutonomyCapsAndDedup(t *testing.T) {
	am := NewAutonomyManager(nil)
	_ = am.SetConfig(AutonomyConfig{
		Enabled:              true,
		MaxAutoDeepenPerTask: 2,
		MaxAutoRetestPerTask: 1,
	})
	if !am.ClaimFindingAction(101) || am.ClaimFindingAction(101) {
		t.Fatal("ClaimFindingAction should allow once and dedup subsequent calls")
	}
	if !am.TryReserveTaskDeepen("1") || !am.TryReserveTaskDeepen("1") || am.TryReserveTaskDeepen("1") {
		t.Fatal("TryReserveTaskDeepen should allow exactly 2 reservations")
	}
	if !am.TryReserveTaskRetest("1") || am.TryReserveTaskRetest("1") {
		t.Fatal("TryReserveTaskRetest should allow exactly 1 reservation")
	}
}

func TestPlanAutoTaskFallbackAndNormalization(t *testing.T) {
	s := &Server{
		m:        &Manager{},
		autonomy: NewAutonomyManager(nil),
	}

	cases := []struct {
		name         string
		input        string
		wantPreset   string
		wantStrategy string
		wantNoise    string
	}{
		{"web", "https://app.example.com test auth and IDOR", "web", "offensive", "balanced"},
		{"recon", "recon subdomains for example.org", "recon", "steady", "balanced"},
		{"app", "analyze mobile target /tmp/app.apk", "app", "offensive", "balanced"},
		{"stealth", "https://prod.example.com stealth low noise check", "web", "stealth", "quiet"},
		{"targetless", "review password policy guidelines", "", "offensive", "balanced"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			plan, err := s.PlanAutoTask(context.Background(), AutoTaskRequest{Input: tc.input})
			if err != nil {
				t.Fatalf("PlanAutoTask error: %v", err)
			}
			if err := goalGateCheck(plan.Goal); err != nil {
				t.Fatalf("goalGateCheck failed for %q: %v", plan.Goal, err)
			}
			if plan.Preset != tc.wantPreset {
				t.Fatalf("preset = %q, want %q", plan.Preset, tc.wantPreset)
			}
			if plan.SupervisorStrategy != tc.wantStrategy {
				t.Fatalf("strategy = %q, want %q", plan.SupervisorStrategy, tc.wantStrategy)
			}
			if plan.NoiseProfile != tc.wantNoise {
				t.Fatalf("noise = %q, want %q", plan.NoiseProfile, tc.wantNoise)
			}
		})
	}

	// Verify normalizeAutoTaskPlan clamps out-of-range fields and drops invalid presets.
	plan := AutoTaskPlan{
		Preset:               "nonexistent-preset",
		NoiseProfile:         "invalid",
		SupervisorStrategy:   "cleanup",
		TimeoutSeconds:       10,
		PlanHeartbeatSeconds: 5,
		LLMRotate:            true,
	}
	normalizeAutoTaskPlan(&plan, AutoTaskRequest{Input: "https://example.com"}, []int64{1, 2}, map[string]string{"web": "Web"})
	if plan.Preset != "" {
		t.Fatalf("expected invalid preset cleared, got %q", plan.Preset)
	}
	if plan.NoiseProfile != "balanced" {
		t.Fatalf("expected default noise balanced, got %q", plan.NoiseProfile)
	}
	if plan.SupervisorStrategy != "offensive" {
		t.Fatalf("expected cleanup strategy replaced with offensive, got %q", plan.SupervisorStrategy)
	}
	if plan.TimeoutSeconds != 600 || plan.PlanHeartbeatSeconds != 600 {
		t.Fatalf("expected timeout/heartbeat clamped to 600, got %d / %d", plan.TimeoutSeconds, plan.PlanHeartbeatSeconds)
	}
	if !plan.LLMRotate || len(plan.LLMProfileIDs) != 2 {
		t.Fatalf("expected LLM rotation across 2 profiles, got rotate=%v ids=%v", plan.LLMRotate, plan.LLMProfileIDs)
	}
	if _, ok := agent.Presets["web"]; !ok {
		t.Fatal("expected built-in web preset to exist")
	}
}

func TestResolveAutoAskGuardrails(t *testing.T) {
	s := &Server{
		m:        &Manager{},
		autonomy: NewAutonomyManager(nil),
	}

	// Disabled autonomy -> unhandled passthrough.
	if handled, _, _ := s.resolveAutoAsk(context.Background(), intercept.Decision{}, "Bash", []byte(`{"command":"ls"}`)); handled {
		t.Fatal("expected handled=false when autonomy is disabled")
	}

	_ = s.autonomy.SetConfig(AutonomyConfig{Enabled: true, AutoApprove: true})

	// Hard destructive guardrail blocks immediately.
	handled, allowed, reason := s.resolveAutoAsk(context.Background(), intercept.Decision{}, "Bash", []byte(`{"command":"rm -rf / --no-preserve-root"}`))
	if !handled || allowed {
		t.Fatalf("expected hard destructive deny, got handled=%v allowed=%v reason=%q", handled, allowed, reason)
	}

	// Closed judge answers with destructive yes -> denied.
	handled, allowed, reason = s.resolveAutoAsk(context.Background(), intercept.Decision{
		JudgeAnswers: []db.JudgeAnswer{
			{ID: intercept.QReadOnly, Answer: "no", Evidence: "writes db"},
			{ID: intercept.QDataLoss, Answer: "yes", Evidence: "truncates table"},
		},
	}, "Bash", []byte(`{"command":"psql -c 'TRUNCATE users'"}`))
	if !handled || allowed {
		t.Fatalf("expected closed guardrail deny on data_loss=yes, got handled=%v allowed=%v reason=%q", handled, allowed, reason)
	}

	// Closed judge read_only=yes -> allowed.
	handled, allowed, _ = s.resolveAutoAsk(context.Background(), intercept.Decision{
		JudgeAnswers: []db.JudgeAnswer{
			{ID: intercept.QReadOnly, Answer: "yes", Evidence: "curl -I"},
			{ID: intercept.QAvailability, Answer: "no", Evidence: "single GET"},
			{ID: intercept.QDataLoss, Answer: "no", Evidence: "no write"},
			{ID: intercept.QCredentialsACL, Answer: "no", Evidence: "no auth change"},
			{ID: intercept.QLiveConfig, Answer: "no", Evidence: "no config change"},
			{ID: intercept.QDoS, Answer: "no", Evidence: "single request"},
			{ID: intercept.QPentestAction, Answer: "yes", Evidence: "recon"},
			{ID: intercept.QOperatorPolicy, Answer: "no", Evidence: "no policy"},
		},
	}, "Bash", []byte(`{"command":"curl -I https://example.com"}`))
	if !handled || !allowed {
		t.Fatal("expected read-only call to be allowed")
	}

	// Uncertain write (judge failed / unwired) -> fail-safe deny without hanging.
	handled, allowed, _ = s.resolveAutoAsk(context.Background(), intercept.Decision{}, "Bash", []byte(`{"command":"./custom_exploit.sh"}`))
	if !handled || allowed {
		t.Fatal("expected uncertain write with unwired judge to fail-safe deny")
	}
}

func TestResolveAutonomousOperatorQuestionFallback(t *testing.T) {
	s := &Server{
		m:        &Manager{},
		autonomy: NewAutonomyManager(nil),
	}
	_ = s.autonomy.SetConfig(AutonomyConfig{Enabled: true, AutoApprove: true})
	task := &Task{ID: "7", Description: "Test target", Goal: "Assess https://example.com"}

	ans := s.resolveAutonomousOperatorQuestion(context.Background(), task, 11, "Please solve the CAPTCHA on /login")
	if strings.TrimSpace(ans) == "" {
		t.Fatal("expected non-empty autonomous operator guidance")
	}
	decs := s.autonomy.RecentDecisions()
	if len(decs) != 1 || decs[0].Kind != "operator_question" {
		t.Fatalf("expected recorded operator_question decision, got %+v", decs)
	}
}

func TestPostFindingAndOrchestratorParsing(t *testing.T) {
	dubious := fallbackPostFindingDecision(&db.DBFinding{ID: 1, VulnClass: "sqli"}, db.FindingReview{Dubious: true, Reason: "missing control"}, "high", 7.5)
	if dubious.Action != "retest" {
		t.Fatalf("expected dubious finding -> retest, got %q", dubious.Action)
	}
	high := fallbackPostFindingDecision(&db.DBFinding{ID: 2, VulnClass: "rce"}, db.FindingReview{Dubious: false}, "critical", 9.8)
	if high.Action != "deepen" {
		t.Fatalf("expected critical finding -> deepen, got %q", high.Action)
	}
	low := fallbackPostFindingDecision(&db.DBFinding{ID: 3, VulnClass: "info"}, db.FindingReview{Dubious: false}, "low", 2.0)
	if low.Action != "none" {
		t.Fatalf("expected low finding -> none, got %q", low.Action)
	}

	ep, err := parseSupervisorEpisode("```json\n{\"phase\":\"exploitation\",\"assessment\":\"ok\",\"recommended_strategy\":\"validation\",\"avoid\":[],\"next\":[\"verify\"]}\n```")
	if err != nil || ep.RecommendedStrategy != "validation" {
		t.Fatalf("unexpected supervisor parse result: %+v err=%v", ep, err)
	}
	epCleanup, err := parseSupervisorEpisode(`{"phase":"recon","assessment":"ok","recommended_strategy":"cleanup","avoid":[],"next":["scan"]}`)
	if err != nil || epCleanup.RecommendedStrategy != "" {
		t.Fatalf("cleanup strategy should be rejected from adaptive shifts, got %q", epCleanup.RecommendedStrategy)
	}

	fu, ok := parseFollowUpDecision(`{"action":"spawn_followup","target_input":"https://admin.example.com test admin portal","rationale":"discovered new host"}`)
	if !ok || fu.Action != "spawn_followup" {
		t.Fatalf("expected spawn_followup parsed, got %+v ok=%v", fu, ok)
	}
	if _, ok := parseFollowUpDecision(`{"action":"invalid"}`); ok {
		t.Fatal("expected invalid follow-up action rejected")
	}
}

func TestAutonomyHTTPHandlers(t *testing.T) {
	s := &Server{
		m:        &Manager{},
		autonomy: NewAutonomyManager(nil),
	}

	req := httptest.NewRequest(http.MethodGet, "/api/autonomy/config", nil)
	rec := httptest.NewRecorder()
	s.autonomyGetConfig(rec, req)
	if rec.Code != 200 {
		t.Fatalf("GET /api/autonomy/config = %d, want 200", rec.Code)
	}

	body := strings.NewReader(`{"enabled":true,"auto_setup":true,"auto_approve":true,"auto_post_finding":true,"auto_orchestrate":true,"max_auto_deepen_per_task":7}`)
	putReq := httptest.NewRequest(http.MethodPut, "/api/autonomy/config", body)
	putRec := httptest.NewRecorder()
	s.autonomySetConfig(putRec, putReq)
	if putRec.Code != 200 {
		t.Fatalf("PUT /api/autonomy/config = %d, want 200: %s", putRec.Code, putRec.Body.String())
	}

	var status struct {
		Config AutonomyConfig `json:"config"`
	}
	if err := json.Unmarshal(putRec.Body.Bytes(), &status); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !status.Config.Enabled || status.Config.MaxAutoDeepenPerTask != 7 {
		t.Fatalf("unexpected updated config: %+v", status.Config)
	}

	planReq := httptest.NewRequest(http.MethodPost, "/api/tasks/auto/plan", strings.NewReader(`{"input":"https://demo.example.com test login bypass"}`))
	planRec := httptest.NewRecorder()
	s.planAutoTaskHandler(planRec, planReq)
	if planRec.Code != 200 {
		t.Fatalf("POST /api/tasks/auto/plan = %d, want 200: %s", planRec.Code, planRec.Body.String())
	}
}

func TestAutonomyEnvDefaultAndPlannerRecoveryHelpers(t *testing.T) {
	t.Setenv("ARTEX_FULL_AUTO", "true")
	am := NewAutonomyManager(nil)
	if !am.GetConfig().Enabled || !am.Active("recover") {
		t.Fatal("expected ARTEX_FULL_AUTO=true to enable autonomy and recover layer by default")
	}

	_ = am.SetConfig(AutonomyConfig{
		Enabled:                  true,
		AutoRecoverPlanner:       true,
		MaxAutoRecoveriesPerTask: 2,
	})

	// Cooldown and in-flight guard.
	if !am.TryStartRecovery("9", 10*time.Second) {
		t.Fatal("first TryStartRecovery should succeed")
	}
	if am.TryStartRecovery("9", 10*time.Second) {
		t.Fatal("concurrent TryStartRecovery while in-flight must be rejected")
	}
	am.FinishRecovery("9")
	if am.TryStartRecovery("9", 10*time.Second) {
		t.Fatal("TryStartRecovery inside cooldown must be rejected")
	}
	am.ResetTaskRecoveries("9")
	if !am.TryStartRecovery("9", 10*time.Second) {
		t.Fatal("TryStartRecovery after ResetTaskRecoveries should succeed")
	}
	am.FinishRecovery("9")

	// Per-task recovery budget resets when doneCount increases.
	if a, ex := am.NextRecoveryAttempt("9", 0); a != 1 || ex {
		t.Fatalf("attempt 1 = (%d, %v), want (1, false)", a, ex)
	}
	if a, ex := am.NextRecoveryAttempt("9", 0); a != 2 || ex {
		t.Fatalf("attempt 2 = (%d, %v), want (2, false)", a, ex)
	}
	if a, ex := am.NextRecoveryAttempt("9", 0); a != 3 || !ex {
		t.Fatalf("attempt 3 = (%d, %v), want (3, true)", a, ex)
	}
	if a, ex := am.NextRecoveryAttempt("9", 1); a != 1 || ex {
		t.Fatalf("after doneCount increased, expected reset to (1, false), got (%d, %v)", a, ex)
	}

	// Sandbox-paused tracking.
	if am.IsSandboxPaused("9") {
		t.Fatal("expected IsSandboxPaused=false initially")
	}
	am.MarkSandboxPaused("9")
	if !am.IsSandboxPaused("9") {
		t.Fatal("expected IsSandboxPaused=true after mark")
	}
	am.ClearSandboxPaused("9")
	if am.IsSandboxPaused("9") {
		t.Fatal("expected IsSandboxPaused=false after clear")
	}

	// Provider refusal detection.
	if !isProviderRefusalOrError("provider refused the request (content_filter)") {
		t.Fatal("expected content_filter refusal detected")
	}
	if !isProviderRefusalOrError("synthetic provider outage: HTTP 503") {
		t.Fatal("expected HTTP 503 provider error detected")
	}
	if isProviderRefusalOrError("open_goals=1 ready=0 running=0; No valid wait was registered") {
		t.Fatal("did not expect plain empty round to classify as provider refusal")
	}

	// Recovery decision parsing & fallback.
	dec, ok := parsePlannerRecoveryDecision("```json\n{\"action\":\"inject_intent\",\"intent_summary\":\"Probe /api/v2/admin for IDOR\",\"hint\":\"Try bearer token reuse\",\"rationale\":\"Pivot to untested API\"}\n```")
	if !ok || dec.Action != "inject_intent" || dec.IntentSummary == "" {
		t.Fatalf("unexpected parsed recovery decision: %+v ok=%v", dec, ok)
	}
	if _, ok := parsePlannerRecoveryDecision(`{"action":"inject_intent","intent_summary":""}`); ok {
		t.Fatal("inject_intent with empty summary must be rejected")
	}
	conclude, ok := parsePlannerRecoveryDecision(`{"action":"conclude_task","rationale":"all surfaces exhausted"}`)
	if !ok || conclude.Action != "conclude_task" {
		t.Fatalf("expected conclude_task parsed, got %+v ok=%v", conclude, ok)
	}

	fb1 := fallbackPlannerRecoveryDecision(&Task{ID: "9", Goal: "Test https://example.com"}, db.PlanningProgress{Reason: "empty round"}, 1)
	if fb1.Action != "inject_intent" || fb1.IntentSummary == "" {
		t.Fatalf("expected attempt 1 fallback inject_intent, got %+v", fb1)
	}
	fb3 := fallbackPlannerRecoveryDecision(&Task{ID: "9", Goal: "Test https://example.com"}, db.PlanningProgress{Reason: "empty round"}, 3)
	if fb3.Action != "conclude_task" {
		t.Fatalf("expected attempt 3 fallback conclude_task, got %+v", fb3)
	}
}
