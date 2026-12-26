package server

// forang_wiring.go — startup wiring for the subsystems ported from FORANG Strike.
//
// The port (9a8c777, 43e91cb) brought over the routes, the handlers and the
// tables, but not FORANG's New() initialisation block. The result was code that
// compiles and answers HTTP but never runs: background loops nobody starts,
// agent hooks nobody injects, and — the worst of them — FORANG_TOKEN never
// minted, so every agent scan/fingerprint tool failed inside a task with
// "platform token not set" for a variable the operator cannot set.
//
// Everything here is idempotent and nil-DB tolerant, so a fresh install boots.

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/webshell"
)

// wirePortedSubsystems starts every FORANG subsystem that needs no request to
// run. Called once from New() after the services the hooks close over exist.
func (s *Server) wirePortedSubsystems() {
	s.supervisor.srv = s
	// The supervisor observes the activity stream to inject strategic hints.
	// Without this call supervisor mode is dead: nothing ever reaches Observe.
	s.engine.SetActivityObserver(s.supervisor.Observe)

	s.wireAgentHooks()
	s.wireAutonomyGuard()
	s.wireAutonomyRecovery()
	s.mintInternalToken()
	s.startPortedLoops()
}

// wireAgentHooks injects the server-side implementations the agent tools call
// out to. Each tool degrades to "no result" while its hook is nil, which is why
// kb_search, dict_add, auto_escalate, egress selection and source-audit mode all
// appeared broken rather than erroring.
func (s *Server) wireAgentHooks() {
	agent.SetKBSearcher(func(q string, topK int) ([]agent.KBHit, int, error) {
		res, total, err := s.kbSearchRetrieval(q, topK)
		hits := make([]agent.KBHit, len(res))
		for i, r := range res {
			hits[i] = agent.KBHit{TaskID: r.TaskID, Title: r.Title, Score: r.Score, Text: r.Text}
		}
		return hits, total, err
	})

	// Egress selection: webshell/escalation tools pick an exit proxy per target
	// subnet instead of always going direct.
	agent.SetTargetProxy(s.exitProxyFor)

	// Source-audit mode narrows the tool surface for tasks flagged audit_mode.
	agent.SetAuditModeResolver(func(taskID int64) bool {
		var on bool
		_ = s.m.PG().QueryRow(`SELECT COALESCE(audit_mode,false) FROM tasks WHERE id=$1`, taskID).Scan(&on)
		return on
	})

	// Engagement safety: tasks whose persisted safety_profile disables
	// exploitation get the offensive tools hidden from the worker, the capability
	// ledger enforced strictly for exploitation-allowed modes, and report_finding
	// requires traffic/PoC proof on exploitation-allowed modes.
	agent.SetExploitationAllowedResolver(func(taskID int64) bool {
		sp, ok := s.taskSafetyProfile(taskID)
		if !ok {
			return true
		}
		return sp.ExploitationAllowed
	})
	agent.SetCapabilityStrictResolver(func(taskID int64) bool {
		sp, ok := s.taskSafetyProfile(taskID)
		return ok && sp.ExploitationAllowed
	})
	agent.SetFindingProofGateResolver(func(taskID int64) bool {
		sp, ok := s.taskSafetyProfile(taskID)
		return ok && sp.ExploitationAllowed
	})

	agent.SetEscalateHooks(
		func(ctx context.Context, vulnType, targetURL string, params map[string]any) (string, error) {
			return s.escalateDeploy(ctx, vulnType, targetURL, params)
		},
		func(ctx context.Context, url, password, encoder, scriptType string) (bool, string, error) {
			cli := &webshell.Client{URL: url, Password: password, Encoder: encoder, ScriptType: scriptType, Timeout: 15 * time.Second}
			if agent.SandboxRequired() {
				cli.Ctx = ctx
				cli.SandboxSender = agent.WebshellSandboxSender()
			}
			res, err := cli.Test()
			if err != nil {
				return false, "", err
			}
			return res.OK, res.Output, nil
		},
	)

	agent.SetDictHooks(
		func(kind, value, note string) error {
			if !validDictKind(kind) {
				return fmt.Errorf("invalid kind: %s", kind)
			}
			s.dictAdd(kind, value, note, "", "manual", 0, 0)
			return nil
		},
		s.queryDictEntries,
	)
}

// taskSafetyProfile returns the task's persisted engagement safety profile
// (tasks.safety_profile). ok is false when the task has no safety profile or the
// row cannot be read; callers then keep their default (exploitation allowed).
func (s *Server) taskSafetyProfile(taskID int64) (guard.SafetyPolicy, bool) {
	if s == nil || s.m == nil || s.m.pg == nil || taskID <= 0 {
		return guard.SafetyPolicy{}, false
	}
	pol, err := s.m.pg.LoadTaskRuntimePolicy(taskID)
	if err != nil || strings.TrimSpace(pol.SafetyProfileJSON) == "" {
		return guard.SafetyPolicy{}, false
	}
	var sp guard.SafetyPolicy
	if err := json.Unmarshal([]byte(pol.SafetyProfileJSON), &sp); err != nil {
		return guard.SafetyPolicy{}, false
	}
	return sp, true
}

// queryDictEntries backs the agent dict_query tool: ranked, filtered browse of
// the dictionary centre.
func (s *Server) queryDictEntries(kind, q string, limit int) ([]agent.DictEntry, error) {
	if !validDictKind(kind) {
		return nil, fmt.Errorf("invalid kind: %s", kind)
	}
	if limit <= 0 || limit > 100 {
		limit = 30
	}
	where := "kind = $1"
	args := []any{kind}
	if q != "" {
		args = append(args, "%"+q+"%")
		where += " AND (value ILIKE $2 OR note ILIKE $2 OR context ILIKE $2)"
	}
	rows, err := s.m.PG().Query(`SELECT kind, value, COALESCE(note,''), COALESCE(context,''), hit_count, last_status
		FROM dict_entries WHERE `+where+` ORDER BY hit_count DESC, updated_at DESC LIMIT `+itoa(limit), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []agent.DictEntry
	for rows.Next() {
		var e agent.DictEntry
		if rows.Scan(&e.Kind, &e.Value, &e.Note, &e.Context, &e.HitCount, &e.LastStatus) == nil {
			out = append(out, e)
		}
	}
	return out, rows.Err()
}

// mintInternalToken signs the loopback API token the agent's scan and
// fingerprint tools send back to the platform. Same key and same validation as
// a login token; it expires with the process and is refreshed on restart.
func (s *Server) mintInternalToken() {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		log.Printf("[auth] internal tool token generation failed (fingerprint/scan tools unavailable): %v", err)
		return
	}
	tok := base64.RawURLEncoding.EncodeToString(raw)
	s.internalToken = tok
	s.internalTokenAt = time.Now()
	if err := os.Setenv("FORANG_TOKEN", tok); err != nil {
		log.Printf("[auth] could not export FORANG_TOKEN: %v", err)
	}
}

// startPortedLoops starts the background loops and seeders FORANG runs from
// New(). Each is a no-op until its feature is configured, so starting them all
// on every boot is safe.
func (s *Server) startPortedLoops() {
	if !s.backgroundLoops {
		return
	}
	s.seedDictBuiltins()      // dictionary centre built-in seeds
	s.seedC2Plugins()         // C2 plugin library (incl. the Windows command set)
	s.ensureC2AuditTable()    // C2 audit log
	s.ensureC2GraphTables()   // C2 attack-path graph
	s.ensureCodeAuditTables() // source-audit uploads ledger + tasks.audit_mode
	s.ensureCleanupColumn()   // tasks.cleanup_mode

	// Trace-cleanup injection: tasks.cleanup_mode → a delete-rule deny is
	// downgraded to AI judge / human approval instead of a hard block.
	guard.CleanupFingerprintResolver = s.cleanupFingerprintsOf
	guard.CleanupTaskResolver = func(taskID int64) bool {
		var on bool
		_ = s.m.PG().QueryRow(`SELECT COALESCE(cleanup_mode,false) FROM tasks WHERE id=$1`, taskID).Scan(&on)
		return on
	}

	s.startFindingReviewLoop()        // findings hub: LLM reviewer drains the queued queue
	s.wireDoctrineResolver()          // command doctrine doc:<id> reuses the preset pipeline
	s.startKBDistillLoop()            // knowledge distillation of terminal tasks
	s.startPocSubLoop()               // POC subscription sync
	s.startPocReindexOnce()           // repair rows the old importer indexed from the wrong YAML field
	s.startNotifyHealthLoop()         // notification channel health probe (every 6h)
	s.StartProxySubscriptionLoop()    // egress proxy subscription polling
	s.startAutonomyOrchestratorLoop() // autonomous multi-task follow-up orchestrator
	s.startAutonomyRecoveryLoop()     // autonomous planner unblock & sandbox-pause recovery
	s.StartFeishuWS(s.ctx)            // Feishu long connection (card approval)
	go s.cleanupOrphanContainers()    // startup sweep of ownerless task containers
}
