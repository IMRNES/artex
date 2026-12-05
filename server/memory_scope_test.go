package server

import (
	"strconv"
	"testing"
)

// The host tag is what makes a memory document reachable by a host-filtered
// recall. It used to be read from `task_scope WHERE kind='domain'`, a kind the
// table's CHECK constraint forbids, so the tag was always empty: every document
// went out untagged and no host-scoped recall could ever find it again. These are
// the kinds that actually exist in the table.
func TestTaskMemoryScopeHostFromDeclaredDomain(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	pg := m.pg

	newTask := func(desc string) *Task {
		t.Helper()
		task, err := m.CreateTask(desc, desc, nil, 0, 0)
		if err != nil {
			t.Fatalf("create task: %v", err)
		}
		return task
	}
	seed := func(task *Task, kind, domain, source string) {
		t.Helper()
		id, err := strconv.ParseInt(task.ID, 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pg.Exec(`INSERT INTO task_scope(task_id, kind, domain, source) VALUES ($1,$2,$3,$4)`, id, kind, domain, source); err != nil {
			t.Fatalf("seed scope: %v", err)
		}
	}
	approve := func(task *Task, domain string) {
		t.Helper()
		id, err := strconv.ParseInt(task.ID, 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pg.Exec(`UPDATE task_scope SET approved_by_operator=true WHERE task_id=$1 AND domain=$2`, id, domain); err != nil {
			t.Fatalf("approve scope: %v", err)
		}
	}

	// A declared root_domain, a declared subdomain, and an auto row that would win
	// on id order alone.
	rootTask := newTask("memory scope root")
	seed(rootTask, "root_domain", "Example.COM", "manual")
	seed(rootTask, "subdomain", "api.example.com", "manual")
	seed(rootTask, "subdomain", "auto-only.example.com", "auto")

	// An unapproved root_domain the agent guessed, next to an approved subdomain.
	// Production has exactly this shape (task 18: `root_domain paddle.net` from
	// the agent, the paddle.com subdomains approved manual), and the operator's
	// statement of the target is the one that must tag the memory.
	approvedTask := newTask("memory scope approved")
	seed(approvedTask, "root_domain", "guessed.example.net", "agent")
	seed(approvedTask, "subdomain", "app.example.net", "manual")
	approve(approvedTask, "app.example.net")

	// Only declared subdomains: no root to prefer, so the first declared one wins.
	subTask := newTask("memory scope sub")
	seed(subTask, "subdomain", "Portal.Example.ORG", "agent")

	// Nothing declared: an auto row is a host the workers happened to touch, not
	// the task's target.
	autoTask := newTask("memory scope auto")
	seed(autoTask, "subdomain", "discovered.example.net", "auto")

	// An IP-only task has no host at all and must not borrow one.
	ipTask := newTask("memory scope ip")
	seed(ipTask, "ip", "", "manual")

	cases := []struct {
		name string
		task *Task
		want string
	}{
		{"declared root_domain wins over a subdomain and an auto row", rootTask, "example.com"},
		{"an approved row beats an unapproved root_domain", approvedTask, "app.example.net"},
		{"declared subdomain is used when there is no root", subTask, "portal.example.org"},
		{"an auto row never supplies the host", autoTask, ""},
		{"an ip scope has no host", ipTask, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, host := taskMemoryScope(m, c.task)
			if host != c.want {
				t.Fatalf("host=%q want %q", host, c.want)
			}
		})
	}
}
