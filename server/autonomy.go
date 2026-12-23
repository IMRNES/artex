package server

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/server/perm"
)

const (
	settingAutonomyConfig = "autonomy.config"
	autonomyDecisionCap   = 100
	// autonomyLLMCallTimeout bounds the one-shot side decisions the autonomy
	// manager asks the LLM for (critique, operator question, post-finding,
	// recovery, follow-up, intake). They run on the same model as the agents:
	// llm_records showed 103 of 116 in one day hitting the old 25-45s caps and
	// falling back to heuristics ("context deadline exceeded"). 90s covers the
	// workers' measured p95 (~100s); the caller still has a deterministic
	// fallback when it expires.
	autonomyLLMCallTimeout = 90 * time.Second
)

// AutonomyConfig controls ARTEX's end-to-end Full-Auto Agent Mode (Autonomous
// with AI Guardrails). Enabled defaults to false so existing deployments and
// tests retain standard human-gated behavior until opted in.
type AutonomyConfig struct {
	Enabled                  bool  `json:"enabled"`
	AutoSetup                bool  `json:"auto_setup"`
	AutoApprove              bool  `json:"auto_approve"`
	AutoPostFinding          bool  `json:"auto_post_finding"`
	AutoOrchestrate          bool  `json:"auto_orchestrate"`
	AutoRecoverPlanner       bool  `json:"auto_recover_planner"`
	AutoHandleTimeout        bool  `json:"auto_handle_timeout"`
	AutoCritique             bool  `json:"auto_critique"`
	ProfileID                int64 `json:"profile_id"`
	MaxAutoDeepenPerTask     int   `json:"max_auto_deepen_per_task"`
	MaxAutoRetestPerTask     int   `json:"max_auto_retest_per_task"`
	MaxAutoChildren          int   `json:"max_auto_children"`
	MaxOrchestrationDepth    int   `json:"max_orchestration_depth"`
	MaxAutoRecoveriesPerTask int   `json:"max_auto_recoveries_per_task"`
	AutoExtendSeconds        int   `json:"auto_extend_seconds"`
	MaxAutoExtensionsPerTask int   `json:"max_auto_extensions_per_task"`
}

func envBoolTrue(key string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(key))) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func defaultAutonomyConfig() AutonomyConfig {
	return AutonomyConfig{
		Enabled:                  envBoolTrue("ARTEX_FULL_AUTO"),
		AutoSetup:                true,
		AutoApprove:              true,
		AutoPostFinding:          true,
		AutoOrchestrate:          true,
		AutoRecoverPlanner:       true,
		AutoHandleTimeout:        true,
		AutoCritique:             true,
		ProfileID:                0,
		MaxAutoDeepenPerTask:     5,
		MaxAutoRetestPerTask:     5,
		MaxAutoChildren:          3,
		MaxOrchestrationDepth:    2,
		MaxAutoRecoveriesPerTask: 6,
		AutoExtendSeconds:        1800,
		MaxAutoExtensionsPerTask: 4,
	}
}

func (c *AutonomyConfig) clamp() {
	if c.ProfileID < 0 {
		c.ProfileID = 0
	}
	if c.MaxAutoDeepenPerTask <= 0 {
		c.MaxAutoDeepenPerTask = 5
	} else if c.MaxAutoDeepenPerTask > 20 {
		c.MaxAutoDeepenPerTask = 20
	}
	if c.MaxAutoRetestPerTask <= 0 {
		c.MaxAutoRetestPerTask = 5
	} else if c.MaxAutoRetestPerTask > 20 {
		c.MaxAutoRetestPerTask = 20
	}
	if c.MaxAutoChildren < 0 {
		c.MaxAutoChildren = 0
	} else if c.MaxAutoChildren > 10 {
		c.MaxAutoChildren = 10
	}
	if c.MaxOrchestrationDepth <= 0 {
		c.MaxOrchestrationDepth = 2
	} else if c.MaxOrchestrationDepth > 4 {
		c.MaxOrchestrationDepth = 4
	}
	if c.MaxAutoRecoveriesPerTask <= 0 {
		c.MaxAutoRecoveriesPerTask = 6
	} else if c.MaxAutoRecoveriesPerTask > 30 {
		c.MaxAutoRecoveriesPerTask = 30
	}
	if c.AutoExtendSeconds <= 0 {
		c.AutoExtendSeconds = 1800
	} else if c.AutoExtendSeconds < 300 {
		c.AutoExtendSeconds = 300
	} else if c.AutoExtendSeconds > 7200 {
		c.AutoExtendSeconds = 7200
	}
	if c.MaxAutoExtensionsPerTask < 0 {
		c.MaxAutoExtensionsPerTask = 0
	} else if c.MaxAutoExtensionsPerTask > 20 {
		c.MaxAutoExtensionsPerTask = 20
	}
}

// AutonomyDecision records one autonomous decision taken by the control plane
// for observability in the Settings UI and audit logs.
type AutonomyDecision struct {
	Timestamp string `json:"timestamp"`
	Kind      string `json:"kind"` // intake|approval|operator_question|post_finding|strategy_shift|orchestrate
	TaskID    string `json:"task_id,omitempty"`
	FindingID int64  `json:"finding_id,omitempty"`
	Action    string `json:"action"`
	Summary   string `json:"summary"`
	Rationale string `json:"rationale,omitempty"`
}

// AutonomyStats summarizes cumulative autonomous actions in the current process.
type AutonomyStats struct {
	TotalApprovals         int `json:"total_approvals"`
	TotalDenials           int `json:"total_denials"`
	TotalOperatorResolved  int `json:"total_operator_resolved"`
	TotalDeepens           int `json:"total_deepens"`
	TotalRetests           int `json:"total_retests"`
	TotalSpawnedTasks      int `json:"total_spawned_tasks"`
	TotalPlannerRecoveries int `json:"total_planner_recoveries"`
	TotalTimeoutExtensions int `json:"total_timeout_extensions"`
	TotalTimeoutRevives    int `json:"total_timeout_revives"`
}

// AutonomyManager owns the configuration, per-task autonomy limits, adaptive
// supervisor strategies, and recent decision audit buffer.
type AutonomyManager struct {
	pg *db.DB
	mu sync.Mutex

	cfg                 AutonomyConfig
	decisions           []AutonomyDecision
	stats               AutonomyStats
	taskStrategy        map[string]string
	taskDeepens         map[string]int
	taskRetests         map[string]int
	actedFindings       map[int64]bool
	reviewRetried       map[int64]bool
	orchestratedTasks   map[int64]bool
	orchestrateAttempts map[int64]int
	recoveryInFlight    map[string]bool
	recoveryLastAt      map[string]time.Time
	recoveryAttempts    map[string]int
	recoveryLastDone    map[string]int
	sandboxPaused       map[string]bool
	taskExtensions      map[string]int
	taskExtLastDone     map[string]int
	taskTimeoutRevives  map[string]int
}

// NewAutonomyManager builds an AutonomyManager backed by pg (nil-tolerant for tests).
func NewAutonomyManager(pg *db.DB) *AutonomyManager {
	am := &AutonomyManager{
		pg:                  pg,
		cfg:                 defaultAutonomyConfig(),
		taskStrategy:        map[string]string{},
		taskDeepens:         map[string]int{},
		taskRetests:         map[string]int{},
		actedFindings:       map[int64]bool{},
		reviewRetried:       map[int64]bool{},
		orchestratedTasks:   map[int64]bool{},
		orchestrateAttempts: map[int64]int{},
		recoveryInFlight:    map[string]bool{},
		recoveryLastAt:      map[string]time.Time{},
		recoveryAttempts:    map[string]int{},
		recoveryLastDone:    map[string]int{},
		sandboxPaused:       map[string]bool{},
		taskExtensions:      map[string]int{},
		taskExtLastDone:     map[string]int{},
		taskTimeoutRevives:  map[string]int{},
	}
	am.loadConfig()
	return am
}

func (am *AutonomyManager) loadConfig() {
	if am.pg == nil {
		return
	}
	raw, ok, err := am.pg.GetSetting(settingAutonomyConfig)
	if err != nil || !ok || strings.TrimSpace(raw) == "" {
		return
	}
	cfg := defaultAutonomyConfig()
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		log.Printf("[autonomy] failed to parse stored config: %v", err)
		return
	}
	cfg.clamp()
	am.mu.Lock()
	am.cfg = cfg
	am.mu.Unlock()
}

// GetConfig returns a copy of the active AutonomyConfig.
func (am *AutonomyManager) GetConfig() AutonomyConfig {
	am.mu.Lock()
	defer am.mu.Unlock()
	return am.cfg
}

// SetConfig clamps, applies, and persists cfg.
func (am *AutonomyManager) SetConfig(cfg AutonomyConfig) error {
	cfg.clamp()
	am.mu.Lock()
	am.cfg = cfg
	am.mu.Unlock()
	if am.pg == nil {
		return nil
	}
	b, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	return am.pg.SetSetting(settingAutonomyConfig, string(b))
}

// Active reports whether global autonomy and the named layer are enabled.
// An unknown layer name reports false: a typo must not silently enable an
// autonomous action the operator never turned on.
func (am *AutonomyManager) Active(layer string) bool {
	if am == nil {
		return false
	}
	am.mu.Lock()
	cfg := am.cfg
	am.mu.Unlock()
	if !cfg.Enabled {
		return false
	}
	switch layer {
	case "setup":
		return cfg.AutoSetup
	case "approve":
		return cfg.AutoApprove
	case "post_finding":
		return cfg.AutoPostFinding
	case "orchestrate":
		return cfg.AutoOrchestrate
	case "recover":
		return cfg.AutoRecoverPlanner
	case "timeout":
		return cfg.AutoHandleTimeout
	case "critique":
		return cfg.AutoCritique
	default:
		return false
	}
}

// RecordDecision appends d to the bounded recent-decisions ring buffer and updates stats.
func (am *AutonomyManager) RecordDecision(d AutonomyDecision) {
	if am == nil {
		return
	}
	if d.Timestamp == "" {
		d.Timestamp = time.Now().UTC().Format(time.RFC3339)
	}
	am.mu.Lock()
	defer am.mu.Unlock()
	switch d.Kind {
	case "approval":
		if d.Action == "allow" {
			am.stats.TotalApprovals++
		} else {
			am.stats.TotalDenials++
		}
	case "operator_question":
		am.stats.TotalOperatorResolved++
	case "post_finding":
		switch d.Action {
		case "deepen":
			am.stats.TotalDeepens++
		case "retest":
			am.stats.TotalRetests++
		}
	case "orchestrate":
		if d.Action == "spawn_followup" {
			am.stats.TotalSpawnedTasks++
		}
	case "planner_recovery":
		am.stats.TotalPlannerRecoveries++
	case "timeout_recovery":
		switch d.Action {
		case "auto_extend":
			am.stats.TotalTimeoutExtensions++
		case "auto_revive":
			am.stats.TotalTimeoutRevives++
		}
	}
	am.decisions = append(am.decisions, d)
	if len(am.decisions) > autonomyDecisionCap {
		am.decisions = am.decisions[len(am.decisions)-autonomyDecisionCap:]
	}
}

// RecentDecisions returns decisions newest-first.
func (am *AutonomyManager) RecentDecisions() []AutonomyDecision {
	am.mu.Lock()
	defer am.mu.Unlock()
	out := make([]AutonomyDecision, len(am.decisions))
	copy(out, am.decisions)
	slices.Reverse(out)
	return out
}

// TaskStrategy returns the adaptive supervisor strategy override for taskID, or "".
func (am *AutonomyManager) TaskStrategy(taskID string) string {
	if am == nil || taskID == "" {
		return ""
	}
	am.mu.Lock()
	defer am.mu.Unlock()
	return am.taskStrategy[taskID]
}

// SetTaskStrategy records an adaptive supervisor strategy override for taskID.
func (am *AutonomyManager) SetTaskStrategy(taskID, strategy string) {
	if am == nil || taskID == "" || strategy == "" {
		return
	}
	am.mu.Lock()
	am.taskStrategy[taskID] = strategy
	am.mu.Unlock()
}

// ClaimFindingAction marks findingID as handled by autonomous post-finding triage.
// Returns false if already claimed.
func (am *AutonomyManager) ClaimFindingAction(findingID int64) bool {
	if am == nil || findingID <= 0 {
		return false
	}
	am.mu.Lock()
	defer am.mu.Unlock()
	if am.actedFindings[findingID] {
		return false
	}
	am.actedFindings[findingID] = true
	return true
}

// ClaimReviewRetry allows one automatic re-queue of a finding review on parse failure.
func (am *AutonomyManager) ClaimReviewRetry(findingID int64) bool {
	if am == nil || findingID <= 0 {
		return false
	}
	am.mu.Lock()
	defer am.mu.Unlock()
	if am.reviewRetried[findingID] {
		return false
	}
	am.reviewRetried[findingID] = true
	return true
}

// TryReserveTaskDeepen atomically checks and increments the per-task deepen cap.
func (am *AutonomyManager) TryReserveTaskDeepen(taskID string) bool {
	if am == nil || taskID == "" {
		return false
	}
	am.mu.Lock()
	defer am.mu.Unlock()
	if am.taskDeepens[taskID] >= am.cfg.MaxAutoDeepenPerTask {
		return false
	}
	am.taskDeepens[taskID]++
	return true
}

// TryReserveTaskRetest atomically checks and increments the per-task retest cap.
func (am *AutonomyManager) TryReserveTaskRetest(taskID string) bool {
	if am == nil || taskID == "" {
		return false
	}
	am.mu.Lock()
	defer am.mu.Unlock()
	if am.taskRetests[taskID] >= am.cfg.MaxAutoRetestPerTask {
		return false
	}
	am.taskRetests[taskID]++
	return true
}

// MarkTaskOrchestrated records that a terminal task has been evaluated for
// follow-up. It returns true only for the caller that set the marker, so a
// restart or a second process cannot re-evaluate (and re-spawn for) a task that
// was already handled. The marker is persisted on the task row; without a
// database (tests) it falls back to the in-memory set.
func (am *AutonomyManager) MarkTaskOrchestrated(taskID int64) bool {
	if am == nil || taskID <= 0 {
		return false
	}
	if am.pg != nil {
		won, err := am.pg.MarkTaskOrchestrated(taskID)
		if err != nil {
			log.Printf("[autonomy] persist orchestrated marker for task %d: %v", taskID, err)
			return false
		}
		return won
	}
	am.mu.Lock()
	defer am.mu.Unlock()
	if am.orchestratedTasks[taskID] {
		return false
	}
	am.orchestratedTasks[taskID] = true
	return true
}

// ClearTaskOrchestrated releases the follow-up marker so the next orchestrator
// tick evaluates the task again. It is used when an evaluation could not finish
// for a transient reason; a completed evaluation (including a deliberate skip)
// keeps the marker.
func (am *AutonomyManager) ClearTaskOrchestrated(taskID int64) {
	if am == nil || taskID <= 0 {
		return
	}
	if am.pg != nil {
		if _, err := am.pg.Exec(`UPDATE tasks SET orchestrated_at = NULL WHERE id = $1`, taskID); err != nil {
			log.Printf("[autonomy] clear orchestrated marker for task %d: %v", taskID, err)
		}
		return
	}
	am.mu.Lock()
	defer am.mu.Unlock()
	delete(am.orchestratedTasks, taskID)
}

// maxOrchestrationRetries bounds how many times a failed follow-up evaluation is
// retried in one process. Without it a persistent LLM or planner failure would
// re-run the evaluation every tick for as long as the task is a candidate.
const maxOrchestrationRetries = 3

// RetryTaskOrchestration records a failed evaluation attempt for taskID and
// reports whether another attempt should be scheduled.
func (am *AutonomyManager) RetryTaskOrchestration(taskID int64) bool {
	if am == nil || taskID <= 0 {
		return false
	}
	am.mu.Lock()
	defer am.mu.Unlock()
	am.orchestrateAttempts[taskID]++
	return am.orchestrateAttempts[taskID] < maxOrchestrationRetries
}

// ResetOrchestrationRetries clears the in-process attempt counter once a task's
// evaluation finally completes, so a later re-run starts with a fresh budget.
func (am *AutonomyManager) ResetOrchestrationRetries(taskID int64) {
	if am == nil || taskID <= 0 {
		return
	}
	am.mu.Lock()
	defer am.mu.Unlock()
	delete(am.orchestrateAttempts, taskID)
}

// IsTaskOrchestrated reports whether taskID has already been evaluated.
func (am *AutonomyManager) IsTaskOrchestrated(taskID int64) bool {
	if am == nil || taskID <= 0 {
		return false
	}
	if am.pg != nil {
		done, err := am.pg.IsTaskOrchestrated(taskID)
		if err != nil {
			log.Printf("[autonomy] read orchestrated marker for task %d: %v", taskID, err)
			return false
		}
		return done
	}
	am.mu.Lock()
	defer am.mu.Unlock()
	return am.orchestratedTasks[taskID]
}

// TryStartRecovery acquires the per-task autonomous recovery slot if not already
// running and outside cooldown.
func (am *AutonomyManager) TryStartRecovery(taskID string, cooldown time.Duration) bool {
	if am == nil || taskID == "" {
		return false
	}
	am.mu.Lock()
	defer am.mu.Unlock()
	if am.recoveryInFlight[taskID] {
		return false
	}
	if last, ok := am.recoveryLastAt[taskID]; ok && cooldown > 0 && time.Since(last) < cooldown {
		return false
	}
	am.recoveryInFlight[taskID] = true
	am.recoveryLastAt[taskID] = time.Now()
	return true
}

// FinishRecovery releases the per-task autonomous recovery slot.
func (am *AutonomyManager) FinishRecovery(taskID string) {
	if am == nil || taskID == "" {
		return
	}
	am.mu.Lock()
	delete(am.recoveryInFlight, taskID)
	am.mu.Unlock()
}

// NextRecoveryAttempt records one recovery attempt for taskID. If doneCount
// increased since the previous attempt, the counter resets so productive tasks
// do not prematurely exhaust their recovery allowance.
func (am *AutonomyManager) NextRecoveryAttempt(taskID string, doneCount int) (attempt int, exceeded bool) {
	if am == nil || taskID == "" {
		return 0, true
	}
	am.mu.Lock()
	defer am.mu.Unlock()
	if prev, ok := am.recoveryLastDone[taskID]; !ok || doneCount > prev {
		am.recoveryLastDone[taskID] = doneCount
		if ok && doneCount > prev {
			am.recoveryAttempts[taskID] = 0
		}
	}
	am.recoveryAttempts[taskID]++
	attempt = am.recoveryAttempts[taskID]
	return attempt, attempt > am.cfg.MaxAutoRecoveriesPerTask
}

// ResetTaskRecoveries clears the recovery attempt counter and cooldown for taskID.
func (am *AutonomyManager) ResetTaskRecoveries(taskID string) {
	if am == nil || taskID == "" {
		return
	}
	am.mu.Lock()
	delete(am.recoveryAttempts, taskID)
	delete(am.recoveryLastAt, taskID)
	delete(am.taskExtensions, taskID)
	delete(am.taskExtLastDone, taskID)
	delete(am.taskTimeoutRevives, taskID)
	am.mu.Unlock()
}

// TryReserveTaskExtension checks and increments the per-task autonomous timeout
// extension counter. Refuses when cap <= 0 or when an idle task made no progress
// since its previous extension.
func (am *AutonomyManager) TryReserveTaskExtension(taskID string, doneCount int, hasActive bool) (int, bool) {
	if am == nil || taskID == "" {
		return 0, false
	}
	am.mu.Lock()
	defer am.mu.Unlock()
	if am.cfg.MaxAutoExtensionsPerTask <= 0 {
		return 0, false
	}
	if !hasActive {
		if prev, ok := am.taskExtLastDone[taskID]; ok && doneCount <= prev {
			return 0, false
		}
	}
	if am.taskExtensions[taskID] >= am.cfg.MaxAutoExtensionsPerTask {
		return 0, false
	}
	am.taskExtensions[taskID]++
	am.taskExtLastDone[taskID] = doneCount
	return am.taskExtensions[taskID], true
}

// TryReserveTimeoutRevive checks and increments the per-task autonomous timeout
// revive counter, bounded by MaxAutoExtensionsPerTask.
func (am *AutonomyManager) TryReserveTimeoutRevive(taskID string) (int, bool) {
	if am == nil || taskID == "" {
		return 0, false
	}
	am.mu.Lock()
	defer am.mu.Unlock()
	if am.cfg.MaxAutoExtensionsPerTask <= 0 || am.taskTimeoutRevives[taskID] >= am.cfg.MaxAutoExtensionsPerTask {
		return 0, false
	}
	am.taskTimeoutRevives[taskID]++
	return am.taskTimeoutRevives[taskID], true
}

// ResetTaskTimeoutCounters clears autonomous timeout extension and revive counters for taskID.
func (am *AutonomyManager) ResetTaskTimeoutCounters(taskID string) {
	if am == nil || taskID == "" {
		return
	}
	am.mu.Lock()
	delete(am.taskExtensions, taskID)
	delete(am.taskExtLastDone, taskID)
	delete(am.taskTimeoutRevives, taskID)
	am.mu.Unlock()
}

// MarkSandboxPaused records that taskID was paused automatically due to sandbox unavailability.
func (am *AutonomyManager) MarkSandboxPaused(taskID string) {
	if am == nil || taskID == "" {
		return
	}
	am.mu.Lock()
	am.sandboxPaused[taskID] = true
	am.mu.Unlock()
}

// ClearSandboxPaused removes the sandbox-paused marker for taskID.
func (am *AutonomyManager) ClearSandboxPaused(taskID string) {
	if am == nil || taskID == "" {
		return
	}
	am.mu.Lock()
	delete(am.sandboxPaused, taskID)
	am.mu.Unlock()
}

// IsSandboxPaused reports whether taskID was auto-paused for sandbox unavailability.
func (am *AutonomyManager) IsSandboxPaused(taskID string) bool {
	if am == nil || taskID == "" {
		return false
	}
	am.mu.Lock()
	defer am.mu.Unlock()
	return am.sandboxPaused[taskID]
}

// StatusPayload builds the HTTP response payload for GET/PUT /api/autonomy/config.
func (am *AutonomyManager) StatusPayload(profiles []supervisorProfileOpt) map[string]any {
	am.mu.Lock()
	cfg := am.cfg
	stats := am.stats
	decisions := make([]AutonomyDecision, len(am.decisions))
	copy(decisions, am.decisions)
	am.mu.Unlock()
	slices.Reverse(decisions)
	if profiles == nil {
		profiles = []supervisorProfileOpt{}
	}
	return map[string]any{
		"config":           cfg,
		"stats":            stats,
		"recent_decisions": decisions,
		"profiles":         profiles,
	}
}

func (s *Server) registerAutonomyRoutes(mux *apiMux) {
	s.handle(mux, "GET /api/autonomy/config", perm.Authenticated, s.autonomyGetConfig)
	s.handle(mux, "PUT /api/autonomy/config", perm.Authenticated, s.autonomySetConfig)
	s.handle(mux, "GET /api/autonomy/modes", perm.Authenticated, s.autonomyModesHandler)
	s.handle(mux, "GET /api/tools/catalog", perm.Authenticated, s.nativeToolCatalogHandler)
	s.handle(mux, "POST /api/tasks/auto/plan", perm.Authenticated, s.planAutoTaskHandler)
	s.handle(mux, "POST /api/tasks/auto", perm.Authenticated, s.createAutoTaskHandler)
	s.handle(mux, "POST /api/tasks/{id}/auto-recover", perm.Authenticated, s.autoRecoverTaskHandler)
	s.handle(mux, "POST /api/tasks/{id}/critique", perm.Authenticated, s.critiqueTaskHandler)
}

func (s *Server) autonomyProfileOpts() []supervisorProfileOpt {
	if s.m == nil || s.m.pg == nil {
		return []supervisorProfileOpt{}
	}
	ps, err := s.m.pg.ListProfiles()
	if err != nil {
		return []supervisorProfileOpt{}
	}
	out := make([]supervisorProfileOpt, 0, len(ps))
	for _, p := range ps {
		out = append(out, supervisorProfileOpt{ID: p.ID, Name: p.Name})
	}
	return out
}

func (s *Server) autonomyProfileID() int64 {
	if s.autonomy == nil {
		return 0
	}
	return s.autonomy.GetConfig().ProfileID
}

func (s *Server) autonomyGetConfig(w http.ResponseWriter, _ *http.Request) {
	if s.autonomy == nil {
		writeErr(w, 503, "autonomy manager unavailable")
		return
	}
	writeJSON(w, 200, s.autonomy.StatusPayload(s.autonomyProfileOpts()))
}

func (s *Server) autonomySetConfig(w http.ResponseWriter, r *http.Request) {
	if s.autonomy == nil {
		writeErr(w, 503, "autonomy manager unavailable")
		return
	}
	var cfg AutonomyConfig
	if err := decode(w, r, &cfg); err != nil {
		writeErr(w, 400, "invalid request body: "+err.Error())
		return
	}
	if err := s.autonomy.SetConfig(cfg); err != nil {
		writeErr(w, 500, fmt.Sprintf("persist autonomy config: %v", err))
		return
	}
	writeJSON(w, 200, s.autonomy.StatusPayload(s.autonomyProfileOpts()))
}
