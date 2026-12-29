package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	neturl "net/url"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/llmrec"
)

// AutoTaskRequest is the minimal input accepted by POST /api/tasks/auto and
// POST /api/tasks/auto/plan. The AI intake planner infers the rest.
type AutoTaskRequest struct {
	Input           string              `json:"input"`
	Name            string              `json:"name,omitempty"`
	Mode            string              `json:"mode,omitempty"`
	RoEText         string              `json:"roe_text,omitempty"`
	CategoryID      *int64              `json:"category_id,omitempty"`
	CompanyIDs      []int64             `json:"company_ids,omitempty"`
	SourceTaskIDs   []string            `json:"source_task_ids,omitempty"`
	Credentials     []taskCredentialReq `json:"credentials,omitempty"`
	CoverageEnabled *bool               `json:"coverage_enabled,omitempty"`
	TargetGate      *bool               `json:"target_gate,omitempty"`
}

// AutoTaskPlan is the AI-chosen configuration for an autonomous penetration-testing task.
type AutoTaskPlan struct {
	Name                 string                 `json:"name"`
	Description          string                 `json:"description"`
	Goal                 string                 `json:"goal"`
	Preset               string                 `json:"preset"`
	EngagementMode       string                 `json:"engagement_mode"`
	ModeReason           string                 `json:"mode_reason,omitempty"`
	SafetyProfile        agent.EngagementSafety `json:"safety_profile"`
	RecommendedSkills    []string               `json:"recommended_skills,omitempty"`
	ParsedRoE            *ParsedRoE             `json:"parsed_roe,omitempty"`
	NoiseProfile         string                 `json:"noise_profile"`
	SupervisorStrategy   string                 `json:"supervisor_strategy"`
	TimeoutSeconds       int                    `json:"timeout_seconds"`
	PlanHeartbeatSeconds int                    `json:"plan_heartbeat_seconds"`
	SeedFirstIntent      bool                   `json:"seed_first_intent"`
	LLMRotate            bool                   `json:"llm_rotate"`
	CoverageEnabled      bool                   `json:"coverage_enabled"`
	LLMProfileIDs        []int64                `json:"llm_profile_ids"`
	Rationale            string                 `json:"rationale"`
	UsedLLM              bool                   `json:"used_llm"`
}

const autoIntakeSystemPrompt = `You are the autonomous engagement architect for ARTEX (an autonomous penetration testing platform).
Given a brief operator input (a URL, domain, IP, repo/file path, or security objective), design the optimal task configuration.

Output strictly ONE JSON object (no markdown fence, no extra prose) with these fields:
{
  "name": "short recognizable task title (max 80 chars)",
  "description": "concise target & context description",
  "goal": "detailed, concrete, testable security assessment goal >= 100 chars naming the exact target host/URL/path and success criteria (or include [targetless] only if no network/file target exists)",
  "preset": "one of the listed preset IDs or empty string \"\" for generic multi-surface pentest",
  "noise_profile": "off|quiet|balanced|aggressive",
  "supervisor_strategy": "steady|validation|offensive|stealth|guarded",
  "timeout_seconds": 0,
  "plan_heartbeat_seconds": 600,
  "seed_first_intent": true,
  "llm_rotate": true,
  "coverage_enabled": true,
  "rationale": "1-2 sentences explaining why these parameters fit the target"
}

Guidance:
- Pick "web" preset for HTTP/HTTPS apps & APIs, "recon" for domain/IP/CIDR discovery, "app" for APK/IPA mobile apps, "miniprogram" for WeChat wxapkg, "incident-response" for forensics/triage, or a matching doc:<id> doctrine if relevant; otherwise "".
- Use "balanced" noise_profile by default, "quiet" + "stealth" supervisor_strategy for production/stealth requests, and "aggressive" + "offensive" for labs/CTFs/authorized deep pentests.
- Use timeout_seconds=0 (no arbitrary wall-clock cutoff; task ends when goals are met or budget is reached) unless a specific time box is requested (600..86400); plan_heartbeat_seconds >= 600.
- Set seed_first_intent=true so workers start probing immediately while the planner decomposes goals.
- Set llm_rotate=true when multiple LLM profiles are available.`

func (s *Server) usableAutoProfileIDs() []int64 {
	if s.m == nil || s.m.pg == nil {
		return nil
	}
	ps, err := s.m.pg.ListProfiles()
	if err != nil {
		return nil
	}
	ids := make([]int64, 0, len(ps))
	for _, p := range ps {
		if _, ok := s.loadProfileConfig(p.ID); ok {
			ids = append(ids, p.ID)
		}
	}
	return ids
}

func (s *Server) validPresetSet() map[string]string {
	out := map[string]string{}
	for k, p := range agent.Presets {
		out[k] = p.Name + ": " + p.Description
	}
	for _, d := range s.loadDoctrines() {
		if strings.TrimSpace(d.ID) != "" {
			out[agent.DoctrinePrefix+d.ID] = "Doctrine " + d.Name
		}
	}
	return out
}

// PlanAutoTask produces a validated AutoTaskPlan from raw operator input.
// If no LLM is available or the model response is unparseable, it falls back
// to deterministic target-aware heuristics.
func (s *Server) PlanAutoTask(ctx context.Context, req AutoTaskRequest) (AutoTaskPlan, error) {
	rawInput := strings.TrimSpace(req.Input)
	if rawInput == "" {
		return AutoTaskPlan{}, errors.New("input is required")
	}

	usableProfiles := s.usableAutoProfileIDs()
	validPresets := s.validPresetSet()

	var sb strings.Builder
	fmt.Fprintf(&sb, "Operator input:\n%s\n\n", rawInput)
	if strings.TrimSpace(req.Name) != "" {
		fmt.Fprintf(&sb, "Preferred name: %s\n", strings.TrimSpace(req.Name))
	}
	fmt.Fprintf(&sb, "Available usable LLM profiles count: %d\n", len(usableProfiles))
	if len(req.CompanyIDs) > 0 {
		fmt.Fprintf(&sb, "Linked company IDs: %v\n", req.CompanyIDs)
	}
	if len(req.SourceTaskIDs) > 0 {
		fmt.Fprintf(&sb, "Inherited source task IDs: %v\n", req.SourceTaskIDs)
	}
	sb.WriteString("Available presets/doctrines:\n")
	for k, desc := range validPresets {
		fmt.Fprintf(&sb, "- %q: %s\n", k, desc)
	}

	plan := fallbackAutoTaskPlan(rawInput, usableProfiles)
	lctx, cancel := context.WithTimeout(ctx, autonomyLLMCallTimeout)
	defer cancel()
	lctx = llmrec.WithWorker(lctx, "autonomy")
	if text, err := s.llmGenerate(lctx, s.autonomyProfileID(), autoIntakeSystemPrompt, sb.String(), 4096); err == nil {
		if parsed, ok := parseAutoTaskPlanJSON(text); ok {
			parsed.UsedLLM = true
			plan = parsed
		}
	}

	normalizeAutoTaskPlan(&plan, req, usableProfiles, validPresets)
	return plan, nil
}

func parseAutoTaskPlanJSON(text string) (AutoTaskPlan, bool) {
	var plan AutoTaskPlan
	s := strings.TrimSpace(stripCodeFence(text))
	if i := strings.Index(s, "{"); i >= 0 {
		if j := strings.LastIndex(s, "}"); j > i {
			s = s[i : j+1]
		}
	}
	if err := json.Unmarshal([]byte(s), &plan); err != nil {
		return AutoTaskPlan{}, false
	}
	if strings.TrimSpace(plan.Goal) == "" && strings.TrimSpace(plan.Description) == "" {
		return AutoTaskPlan{}, false
	}
	return plan, true
}

func fallbackAutoTaskPlan(rawInput string, usableProfiles []int64) AutoTaskPlan {
	lower := strings.ToLower(rawInput)
	preset := ""
	strategy := "offensive"
	noise := "balanced"

	switch {
	case strings.Contains(lower, "wxapkg") || strings.Contains(lower, "miniprogram"):
		preset = "miniprogram"
	case strings.Contains(lower, ".apk") || strings.Contains(lower, ".ipa") || strings.Contains(lower, "mobile"):
		preset = "app"
	case strings.Contains(lower, "incident") || strings.Contains(lower, "forensic"):
		preset = "incident-response"
		strategy = "steady"
		noise = "quiet"
	case strings.Contains(lower, "recon") || strings.Contains(lower, "subdomain") || strings.Contains(lower, "asset"):
		preset = "recon"
		strategy = "steady"
	case strings.Contains(lower, "http://") || strings.Contains(lower, "https://") || goalDomainRE.MatchString(rawInput):
		preset = "web"
	}
	if strings.Contains(lower, "stealth") || strings.Contains(lower, "quiet") || strings.Contains(lower, "low noise") {
		noise = "quiet"
		strategy = "stealth"
	} else if strings.Contains(lower, "ctf") || strings.Contains(lower, "aggressive") || strings.Contains(lower, "lab") {
		noise = "aggressive"
		strategy = "offensive"
	}

	name := firstLine(rawInput, 72)
	desc := rawInput
	goal := fmt.Sprintf("Perform an autonomous end-to-end security assessment against %s: map exposed services and endpoints, verify high-impact vulnerabilities with reproducible evidence, and prove impact within scope.", rawInput)
	if goalGateCheck(goal) != nil {
		goal = fmt.Sprintf("Perform an autonomous security assessment for objective: %s. Map all attack surfaces, test high-value hypotheses, and document reproducible findings. [targetless]", rawInput)
	}

	var profIDs []int64
	rotate := len(usableProfiles) >= 2
	if rotate {
		limit := min(len(usableProfiles), 3)
		profIDs = append([]int64(nil), usableProfiles[:limit]...)
	}

	return AutoTaskPlan{
		Name:                 name,
		Description:          desc,
		Goal:                 goal,
		Preset:               preset,
		NoiseProfile:         noise,
		SupervisorStrategy:   strategy,
		TimeoutSeconds:       0,
		PlanHeartbeatSeconds: 600,
		SeedFirstIntent:      true,
		LLMRotate:            rotate,
		CoverageEnabled:      true,
		LLMProfileIDs:        profIDs,
		Rationale:            "Deterministic heuristic fallback selected target-matched preset, balanced pacing, and immediate first-intent execution.",
		UsedLLM:              false,
	}
}

func normalizeAutoTaskPlan(plan *AutoTaskPlan, req AutoTaskRequest, usableProfiles []int64, validPresets map[string]string) {
	rawInput := strings.TrimSpace(req.Input)
	if strings.TrimSpace(req.Name) != "" {
		plan.Name = strings.TrimSpace(req.Name)
	}
	if strings.TrimSpace(plan.Name) == "" {
		plan.Name = firstLine(rawInput, 72)
	}
	plan.Name = clipText(strings.TrimSpace(plan.Name), 80)

	if strings.TrimSpace(plan.Description) == "" {
		plan.Description = rawInput
	}
	plan.Goal = strings.TrimSpace(plan.Goal)
	if plan.Goal == "" {
		plan.Goal = rawInput
	}
	if err := goalGateCheck(plan.Goal); err != nil {
		if !strings.Contains(plan.Goal, rawInput) {
			plan.Goal = strings.TrimSpace(plan.Goal) + " Target: " + rawInput
		}
		if len(plan.Goal) < goalMinLen {
			plan.Goal += " — enumerate attack surfaces, verify vulnerabilities with reproducible evidence, and confirm impact."
		}
		if goalGateCheck(plan.Goal) != nil {
			plan.Goal += " [targetless]"
		}
	}

	plan.Preset = strings.TrimSpace(plan.Preset)
	if plan.Preset != "" {
		if _, ok := validPresets[plan.Preset]; !ok {
			lower := strings.ToLower(plan.Preset)
			if _, okLower := validPresets[lower]; okLower {
				plan.Preset = lower
			} else {
				plan.Preset = ""
			}
		}
	}

	if _, ok := egress.ProfileByName(plan.NoiseProfile); !ok {
		plan.NoiseProfile = "balanced"
	}
	if _, ok := supervisorStrategies[plan.SupervisorStrategy]; !ok || plan.SupervisorStrategy == "cleanup" {
		if plan.Preset == "recon" || plan.Preset == "incident-response" {
			plan.SupervisorStrategy = "steady"
		} else {
			plan.SupervisorStrategy = "offensive"
		}
	}

	if plan.TimeoutSeconds < 0 {
		plan.TimeoutSeconds = 0
	} else if plan.TimeoutSeconds > 0 && plan.TimeoutSeconds < 600 {
		plan.TimeoutSeconds = 600
	} else if plan.TimeoutSeconds > 86400 {
		plan.TimeoutSeconds = 86400
	}
	if plan.PlanHeartbeatSeconds < 600 {
		plan.PlanHeartbeatSeconds = 600
	}

	if req.CoverageEnabled != nil {
		plan.CoverageEnabled = *req.CoverageEnabled
	} else {
		plan.CoverageEnabled = true
	}

	if len(usableProfiles) >= 2 && plan.LLMRotate {
		limit := min(len(usableProfiles), 3)
		plan.LLMProfileIDs = append([]int64(nil), usableProfiles[:limit]...)
	} else {
		plan.LLMRotate = false
		plan.LLMProfileIDs = nil
	}

	if strings.TrimSpace(plan.Rationale) == "" {
		plan.Rationale = "Selected preset, supervisor strategy, and concurrency defaults based on target characteristics."
	}

	mode, modeReason := agent.DetectEngagementMode(rawInput)
	if strings.TrimSpace(req.Mode) != "" && !strings.EqualFold(strings.TrimSpace(req.Mode), "auto") {
		if m, ok := agent.GetEngagementMode(req.Mode); ok {
			mode = m
			modeReason = "Operator selected engagement mode: " + m.ID
		}
	}
	plan.EngagementMode = mode.ID
	plan.ModeReason = modeReason
	plan.SafetyProfile = mode.Safety
	if plan.Preset == "" && mode.DefaultPreset != "" {
		if _, ok := validPresets[mode.DefaultPreset]; ok {
			plan.Preset = mode.DefaultPreset
		}
	}

	roe := ParseRoE(rawInput, req.RoEText)
	if len(roe.InScope) > 0 || len(roe.OutOfScope) > 0 || len(roe.Constraints) > 0 || len(roe.AllowedPorts) > 0 {
		plan.ParsedRoE = roe
	}
	if roe.PreferStealth || mode.Safety.StealthMode {
		plan.NoiseProfile = "quiet"
		plan.SupervisorStrategy = "stealth"
	}
	if !mode.Safety.ExploitationAllowed || roe.ReadOnly {
		if !strings.Contains(strings.ToLower(plan.Goal), "non-destructive") && !strings.Contains(strings.ToLower(plan.Goal), "read-only") {
			plan.Goal += " Operate strictly in non-destructive, read-only mode without exploitation."
		}
	}
	recs := agent.RecommendSkills(mode.ID, nil, nil, nil, "skills")
	for _, r := range recs {
		if r.Available {
			plan.RecommendedSkills = append(plan.RecommendedSkills, r.Name)
		}
	}
}

func (s *Server) planAutoTaskHandler(w http.ResponseWriter, r *http.Request) {
	var req AutoTaskRequest
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	plan, err := s.PlanAutoTask(r.Context(), req)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"plan": plan})
}

func (s *Server) createAutoTaskHandler(w http.ResponseWriter, r *http.Request) {
	var req AutoTaskRequest
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if strings.TrimSpace(req.Input) == "" {
		writeErr(w, 400, "input is required")
		return
	}
	if len(req.SourceTaskIDs) > db.MaxTaskSourceCount {
		writeErr(w, 400, fmt.Sprintf("at most %d source tasks may be selected", db.MaxTaskSourceCount))
		return
	}
	sourceIDs := make([]int64, 0, len(req.SourceTaskIDs))
	seenSources := map[int64]bool{}
	for _, raw := range req.SourceTaskIDs {
		id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
		if err != nil || id <= 0 || seenSources[id] {
			writeErr(w, 400, "invalid or duplicate source task id")
			return
		}
		if _, ok := s.m.Task(strconv.FormatInt(id, 10)); !ok {
			writeErr(w, 400, fmt.Sprintf("source task #%d not found", id))
			return
		}
		seenSources[id] = true
		sourceIDs = append(sourceIDs, id)
	}
	companyIDs, err := db.NormalizeTaskCompanyIDs(req.CompanyIDs)
	if err != nil {
		writeErr(w, 400, fmt.Sprintf("invalid linked companies: at most %d valid companies may be selected", db.MaxTaskCompanyCount))
		return
	}
	req.CompanyIDs = companyIDs

	if err := s.checkSandboxReady(r.Context()); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}

	plan, err := s.PlanAutoTask(r.Context(), req)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := goalGateCheck(plan.Goal); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	for _, c := range req.Credentials {
		if err := db.ValidateTaskCredentialInput(db.TaskCredentialInput{
			Domain: c.Domain, Username: c.Username, Password: c.Password,
			Source: "user", Note: c.Note,
		}); err != nil {
			writeErr(w, 400, "invalid credential for "+c.Domain+": "+err.Error())
			return
		}
	}

	cov := plan.CoverageEnabled
	rotate := plan.LLMRotate
	var interceptRules []db.TaskInterceptRuleInput
	if plan.ParsedRoE != nil {
		interceptRules = plan.ParsedRoE.InterceptRules
	}
	t, err := s.m.CreateTaskWithOptions(plan.Description, plan.Goal, db.TaskCreateOptions{
		Name:                 plan.Name,
		CategoryID:           req.CategoryID,
		SourceTaskIDs:        sourceIDs,
		CompanyIDs:           req.CompanyIDs,
		LLMProfileIDs:        plan.LLMProfileIDs,
		TimeoutSeconds:       plan.TimeoutSeconds,
		PlanHeartbeatSeconds: plan.PlanHeartbeatSeconds,
		CoverageEnabled:      &cov,
		InterceptRules:       interceptRules,
		LLMRotate:            &rotate,
		TargetGate:           req.TargetGate,
		Preset:               plan.Preset,
	})
	if err != nil {
		if errors.Is(err, db.ErrTaskCategoryInvalid) || errors.Is(err, db.ErrTaskCategoryNotFound) {
			writeErr(w, 400, "task category not found or invalid")
			return
		}
		if errors.Is(err, db.ErrTaskCompanyIDsInvalid) || errors.Is(err, db.ErrTaskCompanyNotFound) {
			writeErr(w, 400, "linked company not found or invalid")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}

	if len(req.Credentials) > 0 && s.m.pg != nil {
		taskNum, _ := strconv.ParseInt(t.ID, 10, 64)
		for _, c := range req.Credentials {
			if _, err := s.m.PG().UpsertTaskCredential(taskNum, db.TaskCredentialInput{
				Domain: c.Domain, Username: c.Username, Password: c.Password,
				Source: "user", Note: c.Note,
			}); err != nil {
				_, _ = s.m.DeleteTask(t.ID, DeleteTaskOptions{})
				writeErr(w, 400, "invalid credential for "+c.Domain+": "+err.Error())
				return
			}
		}
	}

	t.NoiseProfile = plan.NoiseProfile
	if s.autonomy != nil {
		s.autonomy.SetTaskStrategy(t.ID, plan.SupervisorStrategy)
		s.autonomy.RecordDecision(AutonomyDecision{
			Kind:      "intake",
			TaskID:    t.ID,
			Action:    "create_task",
			Summary:   fmt.Sprintf("Auto-configured task %q (preset=%q, strategy=%s, noise=%s)", plan.Name, plan.Preset, plan.SupervisorStrategy, plan.NoiseProfile),
			Rationale: plan.Rationale,
		})
	}

	var roePolicy guard.RoEPolicy
	if plan.ParsedRoE != nil {
		roePolicy = plan.ParsedRoE.RoEPolicy
		if t.Store != nil && len(plan.ParsedRoE.Constraints) > 0 {
			for _, c := range plan.ParsedRoE.Constraints {
				_, _ = t.Store.AddConstraint("deny", c, "autonomy")
			}
		}
	}
	repoURL, repoSlug, isGitRepo := findPublicGitRepoURL(req.Input + " " + plan.Description)
	if isGitRepo {
		// Clone directly into the task's source dir and switch to static audit mode
		// so the agent analyzes local code instead of probing github.com/gitlab.com.
		s.ensureCodeAuditTables()
		dest := filepath.Join(s.m.dir, "tasks", t.ID, "source")
		files, total, _, cerr := caClonePublicRepo(r.Context(), repoURL, dest)
		if cerr != nil {
			_, _ = s.m.DeleteTask(t.ID, DeleteTaskOptions{})
			writeErr(w, 400, fmt.Sprintf("failed to clone repository %s: %v", repoURL, cerr))
			return
		}
		rel := "tasks/" + t.ID + "/source"
		auditGoal := fmt.Sprintf(caAuditGoal, t.ID, "\nRepository cloned from "+repoURL+".\nOriginal request: "+strings.TrimSpace(req.Input))
		if _, err := s.m.PG().Exec(
			`UPDATE tasks SET audit_mode=true, source_path=$2, goal=$3 WHERE id=$1`,
			mustInt64(t.ID), rel, auditGoal,
		); err != nil {
			_, _ = s.m.DeleteTask(t.ID, DeleteTaskOptions{})
			writeErr(w, 500, "failed to configure cloned audit task: "+err.Error())
			return
		}
		plan.Goal = auditGoal
		log.Printf("[codeaudit] auto-cloned %s (%s, %d files / %.1f MB) → audit task #%s", repoURL, repoSlug, files, float64(total)/(1<<20), t.ID)
	}

	if !isGitRepo && strings.EqualFold(plan.SafetyProfile.ScopeStrictness, "strict") && len(roePolicy.AllowedHosts) == 0 && !aiAutoScopeEnabled(s.autonomy) {
		for _, tok := range strings.Fields(req.Input + " " + plan.Description) {
			tok = strings.Trim(tok, ".,;:()[]<>\"'")
			if u, uerr := neturl.Parse(tok); uerr == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() != "" {
				roePolicy.AllowedHosts = append(roePolicy.AllowedHosts, u.Hostname())
				break
			}
		}
	}
	if !isGitRepo && s.m != nil && s.m.assets != nil {
		taskNum, _ := strconv.ParseInt(t.ID, 10, 64)
		if taskNum > 0 {
			for _, tok := range strings.Fields(req.Input + " " + plan.Description) {
				tok = strings.Trim(tok, ".,;:()[]<>\"'")
				if u, uerr := neturl.Parse(tok); uerr == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() != "" {
					_, _ = s.m.assets.AddOperatorScope(taskNum, "root_domain", u.Hostname(), "[ai-auto-scope] initial target")
				}
			}
		}
	}
	var roePtr *guard.RoEPolicy
	if !roePolicy.IsZero() {
		roePtr = &roePolicy
	}
	safetyPolicy := guard.SafetyPolicy{
		ScopeStrictness:     plan.SafetyProfile.ScopeStrictness,
		DoSProtection:       plan.SafetyProfile.DoSProtection,
		ExfiltrationGuard:   plan.SafetyProfile.ExfiltrationGuard,
		ExploitationAllowed: plan.SafetyProfile.ExploitationAllowed,
	}
	t.ApplyPolicies(roePtr, &safetyPolicy)
	if s.m != nil && s.m.pg != nil {
		taskNum, _ := strconv.ParseInt(t.ID, 10, 64)
		var roeJSON, safetyJSON string
		if roePtr != nil {
			if b, jerr := json.Marshal(roePtr); jerr == nil {
				roeJSON = string(b)
			}
		}
		if b, jerr := json.Marshal(safetyPolicy); jerr == nil {
			safetyJSON = string(b)
		}
		_ = s.m.pg.SaveTaskRuntimePolicy(taskNum, db.TaskRuntimePolicy{
			RoEPolicyJSON:     roeJSON,
			SafetyProfileJSON: safetyJSON,
			NoiseProfile:      plan.NoiseProfile,
		})
	}
	if t.Store != nil && !plan.SafetyProfile.ExploitationAllowed {
		_, _ = t.Store.AddConstraint("deny", "Non-destructive / read-only assessment mode: do not exploit vulnerabilities or modify target state", "autonomy")
	}
	if len(plan.RecommendedSkills) > 0 {
		t.NotifyHint("autonomy", []string{
			fmt.Sprintf("[engagement mode: %s] Recommended skill playbooks: %s", plan.EngagementMode, strings.Join(plan.RecommendedSkills, ", ")),
		})
	}
	if plan.NoiseProfile != "" && plan.NoiseProfile != "off" {
		t.NotifyHint("autonomy", []string{
			fmt.Sprintf("[noise profile: %s] Respect the %s pacing/stealth posture for this task.", plan.NoiseProfile, plan.NoiseProfile),
		})
	}

	s.launchTask(t, plan.Description+" "+plan.Goal, plan.SeedFirstIntent, false)
	if s.engine != nil {
		s.engine.emitActivity(t, db.Activity{
			Worker:  "autonomy",
			Kind:    "text",
			Summary: fmt.Sprintf("Full-Auto intake configured task (preset=%s, strategy=%s, noise=%s, rotate=%v)", orDefault(plan.Preset, "generic"), plan.SupervisorStrategy, plan.NoiseProfile, plan.LLMRotate),
			Detail:  plan.Rationale,
		})
	}
	writeJSON(w, 201, map[string]any{
		"task": taskDTO(t, s.resolvedTaskStatus(t)),
		"plan": plan,
	})
}
