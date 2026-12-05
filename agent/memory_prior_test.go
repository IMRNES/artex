package agent

// memory_prior_test.go — the read side that replaced relatedTaskOverviews.
//
// The replacement is only correct if three things hold: it is scoped to the
// task's host (not the whole bank), it drops this task's own documents (the live
// graph already shows them), and it falls back to the built-in path when the
// bank is not the memory source — a task must never lose its memory because a
// side channel is off.

import (
	"context"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/memclient"
)

// priorMemory is a backend that answers a recall with fixed hits and records the
// request it was given.
type priorMemory struct {
	fakeMemory
	hits []memclient.RecallHit
	got  *memclient.RecallRequest
}

func (p *priorMemory) Recall(_ context.Context, req memclient.RecallRequest) (memclient.RecallResponse, error) {
	p.got = &req
	return memclient.RecallResponse{Results: p.hits}, nil
}

func (p *priorMemory) RecallEnabled() bool { return p.read }

func withPriorMemory(t *testing.T, hits ...memclient.RecallHit) *priorMemory {
	t.Helper()
	p := &priorMemory{hits: hits}
	p.bank, p.read = "test-bank", true
	SetMemoryBackend(p)
	t.Cleanup(func() {
		SetMemoryBackend(nil)
		priorWorkByTask.Range(func(k, _ any) bool {
			priorWorkByTask.Delete(k)
			return true
		})
	})
	return p
}

func hit(docID, text, taskTag string) memclient.RecallHit {
	h := memclient.RecallHit{
		ID:         docID,
		DocumentID: docID,
		Text:       text,
		Type:       memclient.FactWorld,
		Tags:       []string{"app:artex", "host:shop.example.com", taskTag},
		Metadata:   map[string]string{"task": strings.TrimPrefix(taskTag, "task:"), "host": "shop.example.com", "kind": "fact"},
	}
	h.Scores.Reranker = 0.62
	return h
}

// priorToolSet builds a planner ToolSet on a real task, because the recall query
// is built from the task's own goal and description: with no store there is no
// question to ask.
func priorToolSet(t *testing.T, host string) *ToolSet {
	t.Helper()
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("prior work", "find what is exposed on shop.example.com", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	ts := NewToolSet(d.Exploration(task.ExplorationID), "planner")
	ts.SetTaskID(task.ID)
	ts.SetMemoryScope(nil, host)
	return ts
}

// The recall must be scoped to the task's host: a company-scoped read on a task
// with no company row degrades to the whole bank, which is every unrelated host
// the deployment ever tested.
func TestPriorWorkIsHostScoped(t *testing.T) {
	p := withPriorMemory(t, hit("artex:fact:1", "An earlier task found the login form injectable on shop.example.com.", "task:7"))
	ts := priorToolSet(t, "Shop.Example.COM")

	entries, used := ts.priorWorkFromBank(context.Background())
	if !used {
		t.Fatal("bank is the memory source but the read reported it unused")
	}
	if p.got == nil {
		t.Fatal("no recall was issued")
	}
	want := []string{"app:artex", "host:shop.example.com"}
	if strings.Join(p.got.Tags, ",") != strings.Join(want, ",") {
		t.Fatalf("tags = %v, want %v (host lowercased, no company tag)", p.got.Tags, want)
	}
	if p.got.TagsMatch != "all_strict" {
		t.Fatalf("tags_match = %q, want all_strict: any-match also pulls untagged rows", p.got.TagsMatch)
	}
	if p.got.MinScores["reranker"] != memoryRecallRerankerFloor {
		t.Fatalf("floor = %v, want %v", p.got.MinScores["reranker"], memoryRecallRerankerFloor)
	}
	if !strings.Contains(p.got.Query, "shop.example.com") {
		t.Fatalf("query does not carry the task's own goal: %q", p.got.Query)
	}
	if len(entries) != 1 || entries[0]["source_task_id"] != "7" {
		t.Fatalf("entries = %#v", entries)
	}
}

// A task with no host has nothing to scope to. Answering from the whole bank
// would put other targets in this task's prompt, so the read is skipped and the
// built-in path stays in charge.
func TestPriorWorkSkippedWithoutHost(t *testing.T) {
	p := withPriorMemory(t, hit("artex:fact:1", "unrelated host memory", "task:7"))
	ts := priorToolSet(t, "")

	if _, used := ts.priorWorkFromBank(context.Background()); used {
		t.Fatal("a hostless task must not recall from the whole bank")
	}
	if p.got != nil {
		t.Fatalf("a recall was issued with tags %v", p.got.Tags)
	}
}

// This task's own documents are the live graph, which graph_overview already
// shows in full. Echoing them spends prompt budget to repeat what the planner
// just read.
func TestPriorWorkDropsOwnTaskDocuments(t *testing.T) {
	withPriorMemory(t,
		hit("artex:fact:1", "this task's own conclusion", "task:42"),
		hit("artex:fact:2", "an earlier task's conclusion", "task:7"),
	)
	ts := priorToolSet(t, "shop.example.com")
	own := "task:" + strconv.FormatInt(ts.taskID, 10)
	hits := []memclient.RecallHit{
		hit("artex:fact:1", "this task's own conclusion", own),
		hit("artex:fact:2", "an earlier task's conclusion", "task:7"),
	}
	p := currentMemoryBackend().(*priorMemory)
	p.hits = hits

	entries, used := ts.priorWorkFromBank(context.Background())
	if !used {
		t.Fatal("read reported unused")
	}
	if len(entries) != 1 {
		t.Fatalf("entries = %#v, want only the earlier task's", entries)
	}
	if entries[0]["document_id"] != "artex:fact:2" {
		t.Fatalf("kept the wrong document: %#v", entries[0])
	}
}

// An empty answer from the bank is the answer: used=true with no entries, so the
// caller does not fall back to the old path and quietly un-replace it.
func TestPriorWorkEmptyAnswerStillReplaces(t *testing.T) {
	withPriorMemory(t)
	ts := priorToolSet(t, "shop.example.com")

	entries, used := ts.priorWorkFromBank(context.Background())
	if !used {
		t.Fatal("an empty recall must still count as the bank answering")
	}
	if len(entries) != 0 {
		t.Fatalf("entries = %#v, want none", entries)
	}
}

// With no bank installed the old path must run: that is the default deployment
// and every unit test.
func TestPriorWorkFallsBackWithNoBackend(t *testing.T) {
	SetMemoryBackend(nil)
	ts := priorToolSet(t, "shop.example.com")
	if _, used := ts.priorWorkFromBank(context.Background()); used {
		t.Fatal("no backend, but the bank reported it was used")
	}
}

// With the reader stage off the bank must not answer, even though it is
// installed and the writer may still be on.
func TestPriorWorkRespectsReaderFlag(t *testing.T) {
	p := withPriorMemory(t, hit("artex:fact:1", "an earlier task's conclusion", "task:7"))
	p.read = false
	ts := priorToolSet(t, "shop.example.com")

	if _, used := ts.priorWorkFromBank(context.Background()); used {
		t.Fatal("reader is off but the bank answered")
	}
	if p.got != nil {
		t.Fatalf("a recall reached the bank with the reader off: %v", p.got.Tags)
	}
}

// graph_overview must emit prior_work instead of related_tasks when the bank
// answers, and the text must go through the data envelope — it is written by
// earlier agents and is data, not an instruction.
func TestPriorWorkIsFramedAndReplacesRelatedTasks(t *testing.T) {
	withPriorMemory(t, hit("artex:fact:1", "An earlier task ruled out the login form on shop.example.com.", "task:7"))
	ts := priorToolSet(t, "shop.example.com")

	out := ts.graphOverviewData()
	if _, ok := out["related_tasks"]; ok {
		t.Error("related_tasks is still emitted: the old path was not replaced")
	}
	prior, ok := out["prior_work"].([]map[string]any)
	if !ok || len(prior) != 1 {
		t.Fatalf("prior_work = %#v", out["prior_work"])
	}
	rendered := renderOverviewSections(out, newDataEnvelope())
	if !strings.Contains(rendered, "field=prior_work") {
		t.Error("prior_work is not framed by the data envelope")
	}
}
