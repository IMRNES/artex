package agent

// memory_fact_test.go — record_fact is the largest class of graph node, and the
// one a later task most needs: "what was already concluded about this host". It
// was not written to the bank at all, which made the bank strictly worse than the
// graph it replaces.

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/memclient"
)

// factToolSet builds a worker ToolSet on a real task: record_fact needs a store
// to write its node to, and the memory hook needs a task id to scope to.
func factToolSet(t *testing.T, host string) *ToolSet {
	t.Helper()
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("fact memory", "probe the login form on shop.example.com", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	as := d.Assets()
	ts := NewToolSet(d.Exploration(task.ExplorationID), "worker#1")
	ts.SetTaskID(task.ID)
	ts.SetAssetStore(as, as.Companies())
	ts.SetMemoryScope(nil, host)
	return ts
}

// A recorded fact must reach the bank as one sentence naming the host, with a
// metadata kind of "fact" so a recall can tell it from a finding.
func TestRecordFactWritesToBank(t *testing.T) {
	f := withFakeMemory(t)
	ts := factToolSet(t, "shop.example.com")

	res, err := ts.recordFact().Call(t.Context(), json.RawMessage(`{"facts":[{"summary":"The login form at /api/login reflects the username parameter unescaped","detail":"verified with a canary payload","confidence":"observed","source":"tool_output"}]}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("record_fact: %v %+v", err, res)
	}

	docs := drainMemory(t, f)
	if len(docs) != 1 {
		t.Fatalf("got %d documents, want 1", len(docs))
	}
	d := docs[0]
	if !strings.HasPrefix(d.ID, "artex:fact:") {
		t.Errorf("document id = %q, want artex:fact:<node id>", d.ID)
	}
	if len(d.Facts) != 1 {
		t.Fatalf("got %d facts, want 1", len(d.Facts))
	}
	fact := d.Facts[0]
	// §5.4: the fact must read as a sentence, not a keyword dump — a terse text
	// scores 0.000 against a real query.
	if !strings.Contains(fact.Text, "exploration conclusion was recorded") {
		t.Errorf("fact is not a sentence: %q", fact.Text)
	}
	if !strings.Contains(fact.Text, "shop.example.com") {
		t.Errorf("fact does not name the host: %q", fact.Text)
	}
	if !strings.Contains(fact.Text, "username parameter unescaped") {
		t.Errorf("fact lost the summary: %q", fact.Text)
	}
	if got := fact.Metadata["kind"]; got != "fact" {
		t.Errorf("metadata kind = %q, want fact", got)
	}
	if got := fact.Metadata["host"]; got != "shop.example.com" {
		t.Errorf("metadata host = %q", got)
	}
	if fact.FactType != memclient.FactWorld {
		t.Errorf("fact_type = %q, want world", fact.FactType)
	}
	if err := d.Validate(); err != nil {
		t.Fatalf("document would be rejected: %v", err)
	}
}

// A negative conclusion is the branch a later task must not re-walk, so "nothing
// found here" is written as deliberately as a finding.
func TestRecordFactWritesNegativeConclusion(t *testing.T) {
	f := withFakeMemory(t)
	ts := factToolSet(t, "shop.example.com")

	res, err := ts.recordFact().Call(t.Context(), json.RawMessage(`{"facts":[{"summary":"No SQL injection on the login form: 40 payloads returned the same generic error","confidence":"observed","source":"tool_output","outcome":"negative"}]}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("record_fact: %v %+v", err, res)
	}
	docs := drainMemory(t, f)
	if len(docs) != 1 {
		t.Fatalf("got %d documents, want 1: a negative conclusion was dropped", len(docs))
	}
	if !strings.Contains(docs[0].Facts[0].Text, "No SQL injection") {
		t.Fatalf("fact lost the negative conclusion: %q", docs[0].Facts[0].Text)
	}
	if got := docs[0].Facts[0].Metadata["outcome"]; got != "negative" {
		t.Errorf("metadata outcome = %q, want negative", got)
	}
}

// The bank is a side channel: with no backend the tool must still work and write
// its graph node. A memory outage is not a reason to lose the fact.
func TestRecordFactWithoutBankStillRecords(t *testing.T) {
	SetMemoryBackend(nil)
	ts := factToolSet(t, "shop.example.com")

	res, err := ts.recordFact().Call(t.Context(), json.RawMessage(`{"facts":[{"summary":"robots.txt disallows /admin","confidence":"observed","source":"tool_output"}]}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("record_fact with no bank: %v %+v", err, res)
	}
}
