package server

import (
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
)

// openAutoScopePG opens the test database and returns nil when no DSN is
// configured, so the PG-backed autonomy scope tests skip cleanly.
func openAutoScopePG(t *testing.T) *db.DB {
	t.Helper()
	dsn := strings.TrimSpace(os.Getenv("ARTEX_PG_DSN"))
	if dsn == "" {
		t.Skip("ARTEX_PG_DSN not set")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	return pg
}

// A company grant freezes that company's whole operator-approved domain/CIDR
// inventory into task egress, so the AI may only re-approve a company the
// operator already selected for this task. Before the fix the company/icp/
// keyword branch returned true before any check, letting the agent grant itself
// a company it was never given.
func TestAIAutoScopeCompanyRequiresOperatorSelection(t *testing.T) {
	pg := openAutoScopePG(t)
	suffix := strconv.FormatInt(time.Now().UnixNano(), 36)

	approvedID, _, _, _, _, err := pg.Companies().CreateCompanyWithScope(
		"AutoScopeApproved-"+suffix, "",
		[]db.ScopeInput{{Kind: "domain", Value: "approved-" + suffix + ".test"}},
		"test", true,
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.Companies().DeleteCompany(approvedID) })

	agentID, _, _, _, _, err := pg.Companies().CreateCompanyWithScope(
		"AutoScopeAgent-"+suffix, "",
		[]db.ScopeInput{{Kind: "domain", Value: "agent-" + suffix + ".test"}},
		"test", true,
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.Companies().DeleteCompany(agentID) })

	task, err := pg.CreateTaskWithOptions("autoscope-company-"+suffix, "goal", db.TaskCreateOptions{
		CompanyIDs: []int64{approvedID},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })

	// The agent attaches a second company to the same task, unapproved.
	if ts, err := pg.Assets().AddAgentScope(task.ID, "company", "AutoScopeAgent-"+suffix, "agent widen", "agent"); err != nil || ts.ApprovedByOperator {
		t.Fatalf("AddAgentScope company: ts=%+v err=%v", ts, err)
	}

	live := &Task{
		ID:   strconv.FormatInt(task.ID, 10),
		Goal: "assess", Description: "assess",
		Guard:       guard.NewWithInterceptor(nil),
		TargetGuard: guard.NewTargetOnly(nil),
	}
	s := &Server{
		m:        &Manager{pg: pg, tasks: map[string]*Task{live.ID: live}},
		autonomy: autonomyWithApprove(t),
	}

	if ok, err := s.approveAIAutoScope(task.ID, "company", "AutoScopeApproved-"+suffix, "already selected"); err != nil || !ok {
		t.Fatalf("operator-selected company must auto-approve, got ok=%v err=%v", ok, err)
	}
	if ok, err := s.approveAIAutoScope(task.ID, "company", "AutoScopeAgent-"+suffix, "agent widen"); err == nil || ok {
		t.Fatalf("agent-added company must not auto-approve, got ok=%v err=%v", ok, err)
	}
	// A company the operator never touched, by id, is refused too.
	if ok, err := s.approveAIAutoScope(task.ID, "company", strconv.FormatInt(agentID, 10), "by id"); err == nil || ok {
		t.Fatalf("unrelated company by id must not auto-approve, got ok=%v err=%v", ok, err)
	}
	// An ICP or keyword row only narrows coverage, so it stays auto-approvable.
	if ok, err := s.approveAIAutoScope(task.ID, "icp", "ICP-"+suffix, "coverage"); err != nil || !ok {
		t.Fatalf("icp scope must auto-approve, got ok=%v err=%v", ok, err)
	}
}

// The per-task host ceiling stops a chain of AI-widened root domains from
// turning a scoped engagement into an open one. Re-adding an existing host does
// not count against the cap.
func TestAIAutoScopeHostCapStopsRunawayWidening(t *testing.T) {
	hosts := make([]string, 0, aiAutoScopeMaxHostsPerTask+1)
	for i := 0; i <= aiAutoScopeMaxHostsPerTask; i++ {
		hosts = append(hosts, "host"+strconv.Itoa(i)+".test")
	}
	task := &Task{
		ID: "1", Goal: "assess", Description: "assess",
		Guard:       guard.NewWithInterceptor(nil),
		TargetGuard: guard.NewTargetOnly(nil),
	}
	task.ApplyPolicies(&guard.RoEPolicy{AllowedHosts: append([]string(nil), hosts[:aiAutoScopeMaxHostsPerTask]...)}, nil)

	if err := checkAIAutoScopeHostCap(task, "host0.test", false); err != nil {
		t.Fatalf("re-adding an existing host must not trip the cap: %v", err)
	}
	if err := checkAIAutoScopeHostCap(task, "brand-new.test", false); err == nil {
		t.Fatal("a new host past the cap must be refused")
	}
}
