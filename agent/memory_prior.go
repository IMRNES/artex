package agent

// memory_prior.go — the read that replaces ARTEX's built-in cross-task
// inheritance (relatedTaskOverviews, tools.go) with the bank.
//
// What the built-in path does, and why it is not enough:
//
//   - it reads only DIRECT source tasks (one level), so work done by a task that
//     was itself sourced from another is invisible;
//   - it hands each source a fixed text budget (48k runes split across sources)
//     and truncates, so the tail of a busy source is simply dropped;
//   - it is a keyword-free dump: the planner has to read every source to find the
//     one line that matters.
//
// The bank answers the same question by meaning, across every task that ever
// wrote about this host or company, and returns the few sentences that match the
// current goal. So when the reader stage is on, graph_overview emits
// `prior_work` from the bank INSTEAD of `related_tasks`.
//
// The fallback is deliberate: with no bank installed (the default deployment,
// and every unit test) the old path still runs. This is a replacement, not a
// removal — a task must never lose its memory because an operator switched a
// side channel off.

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/memclient"
)

const (
	// priorWorkMaxResults caps the entries put into the prompt.
	priorWorkMaxResults = 10
	// priorWorkMaxTokens bounds the recalled text; the graph_overview prompt is
	// already large and this block must not dominate it.
	priorWorkMaxTokens = 1200
	// priorWorkTTL is how long one recall is reused. graph_overview is called at
	// the top of every planning round; a recall is a network round trip plus a
	// rerank, so it is not repeated per tool call.
	priorWorkTTL = 2 * time.Minute
)

// priorWorkCache holds one task's last recall so repeated graph_overview calls in
// one round do not each pay for it.
type priorWorkCache struct {
	mu      sync.Mutex
	taskID  int64
	at      time.Time
	entries []map[string]any
	ok      bool
}

var priorWorkByTask sync.Map // taskID -> *priorWorkCache

// priorWorkQuery is the sentence handed to the bank. It is built from the task's
// own goal and description, because that is the question the planner is about to
// ask: "has anything already been done toward this".
func (t *ToolSet) priorWorkQuery() string {
	if t.ts == nil {
		return ""
	}
	description, goal, err := t.ts.Root()
	if err != nil {
		return ""
	}
	parts := make([]string, 0, 2)
	for _, s := range []string{goal, description} {
		if s = strings.Join(strings.Fields(strings.TrimSpace(s)), " "); s != "" {
			parts = append(parts, s)
		}
	}
	if len(parts) == 0 {
		return ""
	}
	query := strings.Join(parts, " — ")
	if r := []rune(query); len(r) > 400 {
		query = string(r[:400])
	}
	return "What did earlier work on this target already find, try or rule out, for this goal: " + query
}

// priorWorkFromBank recalls the earlier work relevant to this task. used reports
// whether the bank is the memory source at all — true whenever the reader stage
// is on, even when nothing matched, because an empty answer from the bank is the
// answer and falling back to the old path would silently un-replace it. It
// returns nil entries (not an error) on a failed read: memory is a side channel
// and a dead bank must leave the planner with the live graph.
func (t *ToolSet) priorWorkFromBank(ctx context.Context) (entries []map[string]any, used bool) {
	backend := currentMemoryBackend()
	if backend == nil || t.taskID <= 0 {
		return nil, false
	}
	if g, ok := backend.(RecallGate); ok && !g.RecallEnabled() {
		return nil, false
	}
	query := t.priorWorkQuery()
	if query == "" {
		return nil, false
	}

	if cached, ok := priorWorkByTask.Load(t.taskID); ok {
		c := cached.(*priorWorkCache)
		c.mu.Lock()
		if c.ok && time.Since(c.at) < priorWorkTTL {
			out := c.entries
			c.mu.Unlock()
			return out, true
		}
		c.mu.Unlock()
	}

	// Host-scoped, not company-scoped: the question is about THIS target, and a
	// company-scoped read on a task with no company row degrades to the whole
	// bank (prod: every task has company_id NULL), which would fill the prompt
	// with unrelated hosts. With no host there is nothing to scope to, so the
	// read is skipped rather than answered from the whole bank.
	host := strings.ToLower(strings.TrimSpace(t.memoryScope.Host))
	if host == "" {
		return nil, false
	}
	tags, strict := t.memoryRecallTags("global", host)
	req := memclient.RecallRequest{
		Query:     query,
		Budget:    "mid",
		MaxTokens: priorWorkMaxTokens,
		Types:     []string{memclient.FactWorld, memclient.FactExperience},
		Tags:      tags,
		TagsMatch: strict,
		MinScores: map[string]float64{"reranker": memoryRecallRerankerFloor},
	}
	// A recall the planner waits on must not stall a planning round: the bank's
	// own budget is ~1.4 s at mid, so anything past this is a fault, not slowness.
	rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	resp, err := backend.Recall(rctx, req)
	if err != nil {
		// The bank is the memory source, but this read failed. Say "not used" so
		// the caller falls back to the live graph view: a failed recall must not
		// present itself as "there is nothing to remember".
		return nil, false
	}

	own := fmt.Sprintf("task:%d", t.taskID)
	entries = make([]map[string]any, 0, len(resp.Results))
	for _, h := range resp.Results {
		if len(entries) >= priorWorkMaxResults {
			break
		}
		// This task's own documents are the live graph, which graph_overview
		// already shows in full. Echoing them here would spend prompt budget to
		// say what the planner just read.
		skip := false
		for _, tag := range h.Tags {
			if tag == own {
				skip = true
				break
			}
		}
		if skip || strings.TrimSpace(h.Text) == "" {
			continue
		}
		entry := map[string]any{
			"text":        h.Text,
			"type":        h.Type,
			"document_id": h.DocumentID,
			"reranker":    round2(h.Scores.Reranker),
		}
		if v := h.Metadata["task"]; v != "" {
			entry["source_task_id"] = v
		}
		if v := h.Metadata["host"]; v != "" {
			entry["host"] = v
		}
		if v := h.Metadata["kind"]; v != "" {
			entry["kind"] = v
		}
		entries = append(entries, entry)
	}

	c, _ := priorWorkByTask.LoadOrStore(t.taskID, &priorWorkCache{})
	cache := c.(*priorWorkCache)
	cache.mu.Lock()
	cache.taskID, cache.at, cache.entries, cache.ok = t.taskID, time.Now(), entries, true
	cache.mu.Unlock()
	return entries, true
}

// forgetPriorWork drops a task's cached recall. Called when a run ends, so a
// later task id cannot inherit a stale answer and the map does not grow with the
// process.
func forgetPriorWork(taskID int64) {
	if taskID > 0 {
		priorWorkByTask.Delete(taskID)
	}
}

// ForgetTaskPriorWork is forgetPriorWork for the engine's task teardown: a task
// that has stopped must not hand its cached prior-work recall to whatever task
// id the database hands out next.
func ForgetTaskPriorWork(taskID string) {
	if id, err := strconv.ParseInt(taskID, 10, 64); err == nil {
		forgetPriorWork(id)
	}
}
