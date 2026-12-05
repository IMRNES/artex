package agent

// memory.go — ARTEX's write path into a Hindsight bank configured as a
// zero-LLM bank (retain_extraction_mode "chunks", observations off, no
// consolidation). ARTEX composes the facts itself from the exploration graph,
// which is already deterministic; the bank only stores, embeds, resolves
// entities and builds links.
//
// Design rules, all from docs/hindsight-memory-plan.md:
//
//   - One document per object (artex:finding:<id>, artex:action:<id>, …) and
//     update_mode replace, so no document grows without bound (§6.1) and a
//     changed finding does not re-embed a whole task.
//   - The recall unit is a fact, never a chunk (§4.4). A document without facts
//     is imported and then invisible, so every document built here carries one.
//   - Facts are full sentences followed by a field tail; a keyword dump scores
//     ~0 on the reranker (§5.4).
//   - Metadata values are strings (§4.6); a bool is a 400.
//   - Everything is redacted before it leaves the process (§6.3).
//
// Writing is side-channel bookkeeping: a failure here never changes a tool's
// outcome, and the graph stays the source of truth (§11).

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/memclient"
)

// MemoryBackend is the bank as seen from the agent package. Installed once by
// the server; nil means the feature is off and every call is a no-op.
type MemoryBackend interface {
	// WriteDocuments imports the documents (one archive, mode=merge,
	// document_conflict=replace) and waits for the operation to complete.
	WriteDocuments(ctx context.Context, docs []memclient.Document) error
	// Recall runs one recall against the bank.
	Recall(ctx context.Context, req memclient.RecallRequest) (memclient.RecallResponse, error)
	// BankID names the bank, for a tool result that names its source.
	BankID() string
}

var (
	memoryMu      sync.RWMutex
	memoryBackend MemoryBackend
)

// SetMemoryBackend installs (or, with nil, removes) the bank backend.
func SetMemoryBackend(b MemoryBackend) {
	memoryMu.Lock()
	memoryBackend = b
	memoryMu.Unlock()
}

// MemoryEnabled reports whether a backend is installed.
func MemoryEnabled() bool {
	memoryMu.RLock()
	defer memoryMu.RUnlock()
	return memoryBackend != nil
}

// RecallGate is optionally implemented by a MemoryBackend that also knows
// whether the reader stage is on. A backend that does not implement it is
// treated as readable, because installing one at all means the operator asked
// for memory.
type RecallGate interface{ RecallEnabled() bool }

// MemoryRecallAvailable reports whether recall_memory should be offered to the
// model at all. A tool that is always present but always answers "not
// configured" wastes a turn and teaches the model that this target has no
// history, which is the wrong lesson.
func MemoryRecallAvailable() bool {
	b := currentMemoryBackend()
	if b == nil {
		return false
	}
	if g, ok := b.(RecallGate); ok {
		return g.RecallEnabled()
	}
	return true
}

func currentMemoryBackend() MemoryBackend {
	memoryMu.RLock()
	defer memoryMu.RUnlock()
	return memoryBackend
}

// ---- document shapes ----

// memoryScope is the tag scope of one task's documents.
type memoryScope struct {
	TaskID   int64
	Company  int64 // 0 = the task has no company; recall then scopes on app:artex only
	Host     string
	Platform string
}

func (s memoryScope) tags(kind string) []string {
	tags := []string{"app:artex"}
	if s.Company > 0 {
		tags = append(tags, fmt.Sprintf("company:%d", s.Company))
	}
	if s.TaskID > 0 {
		tags = append(tags, fmt.Sprintf("task:%d", s.TaskID))
	}
	if kind != "" {
		tags = append(tags, "kind:"+kind)
	}
	if s.Host != "" {
		tags = append(tags, "host:"+strings.ToLower(s.Host))
	}
	return memclient.SortedTags(tags)
}

// meta is the string-only metadata map the importer requires.
type meta map[string]string

func (m meta) set(k, v string) {
	v = strings.TrimSpace(v)
	if v == "" {
		return
	}
	m[k] = memclient.Redact(v)
}

// setInt records an integer as a string: a JSON number is rejected by
// TransferFact.metadata, which is dict[str, str] (§4.6).
func (m meta) setInt(k string, v int64) {
	if v != 0 {
		m[k] = fmt.Sprintf("%d", v)
	}
}

// memoryDocument is one document under construction: the sentence for the
// fact, the field tail, and the identity that makes the write idempotent.
type memoryDocument struct {
	id       string
	kind     string
	scope    memoryScope
	text     string // full sentence, the fact body
	tail     string // field list appended to the sentence
	entities []string
	meta     meta
}

// build turns the document into the transfer shape. The original text is the
// fact text itself: with one fact per document the chunk is just that fact, so
// a recall hit returns exactly the sentence and nothing to re-parse.
//
// The text is still pre-split: every caller is bounded well below the limit
// today, but a body that grew past it would otherwise reach the bank's chunker,
// which cuts mid-sentence (§6.4). The fact always points at chunk 0, which holds
// the start of the sentence.
func (d memoryDocument) build() (memclient.Document, error) {
	full := strings.TrimSpace(d.text)
	if d.tail != "" {
		full += " " + strings.TrimSpace(d.tail)
	}
	full = memclient.Redact(full)
	entities := make([]memclient.Entity, 0, len(d.entities))
	for _, e := range d.entities {
		e = memclient.Redact(strings.TrimSpace(e))
		if e == "" {
			continue
		}
		entities = append(entities, memclient.Entity{Text: e, Type: entityType(e)})
	}
	doc := memclient.Document{
		ID:           d.id,
		OriginalText: full,
		RetainParams: memclient.RetainParams{
			Context:           memclient.Redact(d.context()),
			Metadata:          d.metaStrings(),
			Entities:          entities,
			ResolveEntities:   true,
			ObservationScopes: [][]string{{"app:artex"}},
		},
		Tags:   d.scope.tags(d.kind),
		Chunks: memclient.SplitChunks(full, memclient.FactMaxChars),
		Facts: []memclient.Fact{{
			Text:              full,
			FactType:          factTypeForKind(d.kind),
			ChunkIndex:        0,
			Context:           memclient.Redact(d.context()),
			MentionedAt:       time.Now().UTC().Format(time.RFC3339),
			Entities:          entityTexts(entities),
			Metadata:          d.metaStrings(),
			Tags:              d.scope.tags(d.kind),
			ObservationScopes: [][]string{{"app:artex"}},
			CausalRelations:   []memclient.CausalRelation{},
		}},
	}
	return doc, doc.Validate()
}

func (d memoryDocument) context() string {
	parts := []string{"ARTEX " + d.kind}
	if d.scope.TaskID > 0 {
		parts = append(parts, fmt.Sprintf("task %d", d.scope.TaskID))
	}
	if d.scope.Company > 0 {
		parts = append(parts, fmt.Sprintf("company %d", d.scope.Company))
	}
	if d.scope.Host != "" {
		parts = append(parts, "host "+d.scope.Host)
	}
	return strings.Join(parts, ", ")
}

func (d memoryDocument) metaStrings() map[string]string {
	out := map[string]string{"platform": "artex", "kind": d.kind}
	for k, v := range d.meta {
		out[k] = v
	}
	if d.scope.TaskID > 0 {
		out["task"] = fmt.Sprintf("%d", d.scope.TaskID)
	}
	if d.scope.Company > 0 {
		out["company"] = fmt.Sprintf("%d", d.scope.Company)
	}
	if d.scope.Host != "" {
		out["host"] = d.scope.Host
	}
	return out
}

// factTypeForKind maps an exploration node kind onto the two fact types the
// importer accepts. "observation" is consolidation-only and never written.
func factTypeForKind(kind string) string {
	switch kind {
	case db.KindFinding, db.KindFact:
		return memclient.FactWorld
	default: // intent, action, hint, digest, lesson
		return memclient.FactExperience
	}
}

// entityType is a coarse label; the bank resolves the rest.
func entityType(text string) string {
	switch {
	case strings.HasPrefix(text, "/") || strings.Contains(text, "?"):
		return "ENDPOINT"
	case strings.Contains(text, ".") && !strings.ContainsAny(text, " /"):
		return "HOST"
	default:
		return "TERM"
	}
}

func entityTexts(es []memclient.Entity) []string {
	out := make([]string, 0, len(es))
	for _, e := range es {
		out = append(out, e.Text)
	}
	return out
}

// ---- the writer ----

// memoryWriter batches documents and flushes them as one archive. It is a
// fire-and-forget side channel: callers hand it a document and move on, and a
// flush failure is logged, never returned.
//
// One archive per flush, at most memoryBatchMax documents (the measured 200
// document import takes ~27 s, which is why the batch is bounded and the flush
// runs off the caller's goroutine).
type memoryWriter struct {
	mu      sync.Mutex
	pending map[string]memclient.Document // keyed by document id: a re-write of the same object replaces the queued copy
	order   []string
	flushCh chan struct{}
	done    chan struct{}
	once    sync.Once
}

const (
	memoryBatchMax     = 200
	memoryFlushGap     = 2 * time.Second
	memoryFlushTimeout = 3 * time.Minute
)

var taskMemoryWriter = &memoryWriter{
	pending: map[string]memclient.Document{},
	flushCh: make(chan struct{}, 1),
	done:    make(chan struct{}),
}

// enqueue adds one document to the task-wide queue and asks the flusher to run.
func (w *memoryWriter) enqueue(doc memclient.Document) {
	w.mu.Lock()
	if _, ok := w.pending[doc.ID]; !ok {
		w.order = append(w.order, doc.ID)
	}
	w.pending[doc.ID] = doc
	full := len(w.pending) >= memoryBatchMax
	w.mu.Unlock()
	w.kick()
	if full {
		go w.flush()
	}
}

// kick starts the background flusher once, and nudges it.
func (w *memoryWriter) kick() {
	w.once.Do(func() { go w.loop() })
	select {
	case w.flushCh <- struct{}{}:
	default:
	}
}

func (w *memoryWriter) loop() {
	timer := time.NewTimer(memoryFlushGap)
	defer timer.Stop()
	for {
		select {
		case <-w.done:
			return
		case <-w.flushCh:
			// Coalesce a burst: one flush per window, not one per document.
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(memoryFlushGap)
		case <-timer.C:
			w.flush()
			timer.Reset(memoryFlushGap)
		}
	}
}

// flush drains the queue in batches. A failed batch is dropped: retrying it
// would re-embed every fact at full cost (§4.7), and the graph still holds the
// truth.
func (w *memoryWriter) flush() {
	backend := currentMemoryBackend()
	for {
		w.mu.Lock()
		if len(w.order) == 0 || backend == nil {
			w.mu.Unlock()
			return
		}
		n := min(len(w.order), memoryBatchMax)
		ids := append([]string(nil), w.order[:n]...)
		docs := make([]memclient.Document, 0, n)
		for _, id := range ids {
			if d, ok := w.pending[id]; ok {
				docs = append(docs, d)
				delete(w.pending, id)
			}
		}
		w.order = append([]string(nil), w.order[n:]...)
		w.mu.Unlock()
		if len(docs) == 0 {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), memoryFlushTimeout)
		err := backend.WriteDocuments(ctx, docs)
		cancel()
		if err != nil {
			slog.Warn("[memory] bank write failed; the exploration graph remains the source of truth", "documents", len(docs), "err", err)
		}
	}
}

// FlushMemory writes everything queued right now and waits for it. Called at
// task shutdown so the last findings reach the bank; tests call it directly.
func FlushMemory(ctx context.Context) error {
	backend := currentMemoryBackend()
	if backend == nil {
		return nil
	}
	taskMemoryWriter.mu.Lock()
	docs := make([]memclient.Document, 0, len(taskMemoryWriter.order))
	for _, id := range taskMemoryWriter.order {
		if d, ok := taskMemoryWriter.pending[id]; ok {
			docs = append(docs, d)
		}
	}
	taskMemoryWriter.pending = map[string]memclient.Document{}
	taskMemoryWriter.order = nil
	taskMemoryWriter.mu.Unlock()
	if len(docs) == 0 {
		return nil
	}
	for start := 0; start < len(docs); start += memoryBatchMax {
		end := min(start+memoryBatchMax, len(docs))
		if err := backend.WriteDocuments(ctx, docs[start:end]); err != nil {
			return err
		}
	}
	return nil
}

// NoteIntentTerminal records a finished intent as an experience fact. Exported
// for the engine, which owns the intent-state write and holds no ToolSet for
// the settling worker.
func NoteIntentTerminal(taskID int64, companies []int64, host string, intent *db.Node, state string) {
	if currentMemoryBackend() == nil || intent == nil || taskID <= 0 {
		return
	}
	ts := &ToolSet{taskID: taskID}
	ts.SetMemoryScope(companies, host)
	ts.memoryRecordIntent(intent, state)
}

// NoteDigest records a freshly built cold-digest body. Exported for the
// compactor, which runs in the background without a ToolSet.
func NoteDigest(taskID int64, companies []int64, host string, digestID int64, body string) {
	if currentMemoryBackend() == nil || digestID <= 0 || taskID <= 0 {
		return
	}
	ts := &ToolSet{taskID: taskID}
	ts.SetMemoryScope(companies, host)
	ts.memoryRecordDigest(digestID, body)
}

// NoteLesson records one extracted RSI lesson. Exported for the lesson
// extractor, which runs outside any task ToolSet.
func NoteLesson(taskID int64, companies []int64, host string, lessonID int64, cue, action string, support int) {
	if currentMemoryBackend() == nil || lessonID <= 0 || taskID <= 0 {
		return
	}
	ts := &ToolSet{taskID: taskID}
	ts.SetMemoryScope(companies, host)
	ts.memoryRecordLesson(lessonID, cue, action, support)
}

// ---- ToolSet hooks ----

// SetMemoryScope records the tag scope the documents of this run carry. Called
// once per run by the engine; an empty scope disables writing for the run.
func (t *ToolSet) SetMemoryScope(companies []int64, host string) {
	t.memoryScope = memoryScope{TaskID: t.taskID, Host: strings.TrimSpace(host)}
	if len(companies) > 0 {
		t.memoryScope.Company = companies[0]
	}
}

// memoryDoc records one document, if the feature is on.
func (t *ToolSet) memoryDoc(kind, id, text, tail string, entities []string, m meta) {
	t.memoryDocAt("", kind, id, text, tail, entities, m)
}

// memoryDocAt is memoryDoc with an explicit host for the document's tags. A
// finding resolved from an asset knows its host before the run scope does, and a
// document without a host: tag is invisible to a host-filtered recall even
// though its metadata names the host.
func (t *ToolSet) memoryDocAt(host, kind, id, text, tail string, entities []string, m meta) {
	if currentMemoryBackend() == nil || t.taskID <= 0 || strings.TrimSpace(text) == "" {
		return
	}
	scope := t.memoryScope
	if scope.TaskID == 0 {
		scope.TaskID = t.taskID
	}
	if strings.TrimSpace(scope.Host) == "" {
		scope.Host = strings.TrimSpace(host)
	}
	doc, err := memoryDocument{
		id: id, kind: kind, scope: scope,
		text: text, tail: tail, entities: entities, meta: m,
	}.build()
	if err != nil {
		slog.Debug("[memory] document rejected before the bank", "id", id, "err", err)
		return
	}
	taskMemoryWriter.enqueue(doc)
}

// memoryRecordFinding writes one finding as a world fact. The sentence states
// what was confirmed and where; the tail carries the field list a recall needs
// to be actionable without a second lookup.
func (t *ToolSet) memoryRecordFinding(in db.RecordFindingInput, findingID, nodeID int64) {
	if currentMemoryBackend() == nil {
		return
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		name = strings.TrimSpace(in.Summary)
	}
	host := t.memoryScope.Host
	if host == "" && len(in.AssetIDs) > 0 {
		host = t.assetHost(in.AssetIDs[0])
	}
	sentence := fmt.Sprintf("A %s-severity %s was confirmed on %s: %s",
		orUnknown(in.Severity), orUnknown(in.VulnClass), hostOrTarget(host), sentenceClause(name, in.Summary))
	tail := tailFields(
		"task", fmt.Sprint(in.TaskID),
		"finding_id", fmt.Sprint(findingID),
		"host", host,
		"vulnclass", in.VulnClass,
		"severity", in.Severity,
		"confidence", in.Confidence,
		"cve", in.CVE,
		"cwe", in.CWE,
	)
	m := meta{}
	m.set("node", fmt.Sprint(nodeID))
	m.set("kind", "finding")
	m.set("vulnclass", in.VulnClass)
	m.set("severity", in.Severity)
	m.set("confidence", in.Confidence)
	m.set("cve", in.CVE)
	m.set("cwe", in.CWE)
	m.set("status", "confirmed")
	m.setInt("finding_id", findingID)
	t.memoryDocAt(host, db.KindFinding, fmt.Sprintf("artex:finding:%d", nodeID), sentence, tail, hostEntities(host), m)
}

// memoryRecordAction writes one executed action as an experience fact.
func (t *ToolSet) memoryRecordAction(action, summary, result string) {
	if currentMemoryBackend() == nil || t.ownerNode <= 0 {
		return
	}
	if strings.TrimSpace(summary) == "" {
		return
	}
	sentence := fmt.Sprintf("The agent ran %s: %s", orUnknown(action), summaryClause(summary))
	tail := tailFields("task", fmt.Sprint(t.taskID), "tool", action, "host", t.memoryScope.Host)
	m := meta{}
	m.set("kind", "action")
	m.set("tool", action)
	m.set("result", result)
	m.setInt("intent", t.ownerNode)
	// The action document id is per (intent, action, summary) so two identical
	// actions of one intent collapse while distinct ones stay separate.
	t.memoryDoc(db.KindAction, fmt.Sprintf("artex:action:%d:%s", t.ownerNode, shortHash(action+"\x00"+summary)), sentence, tail, hostEntities(t.memoryScope.Host), m)
}

// memoryRecordIntent writes a terminal intent as an experience fact, so a
// later task can recall what was already tried on a host.
func (t *ToolSet) memoryRecordIntent(intent *db.Node, state string) {
	if currentMemoryBackend() == nil || intent == nil {
		return
	}
	var p struct {
		Summary string `json:"summary"`
	}
	_ = json.Unmarshal(intent.Payload, &p)
	if strings.TrimSpace(p.Summary) == "" {
		return
	}
	sentence := fmt.Sprintf("An exploration direction ended %s: %s", orUnknown(state), summaryClause(p.Summary))
	tail := tailFields("task", fmt.Sprint(t.taskID), "intent", fmt.Sprint(intent.ID), "host", t.memoryScope.Host)
	m := meta{}
	m.set("kind", "intent")
	m.set("state", state)
	m.setInt("intent", intent.ID)
	t.memoryDoc(db.KindIntent, fmt.Sprintf("artex:intent:%d", intent.ID), sentence, tail, hostEntities(t.memoryScope.Host), m)
}

// memoryRecordHint writes one hint as an experience fact: a blocked branch is
// exactly the thing a later task must not re-walk.
func (t *ToolSet) memoryRecordHint(nodeID int64, text string) {
	if currentMemoryBackend() == nil {
		return
	}
	sentence := "An operator or agent hint was recorded for this target: " + summaryClause(text)
	m := meta{}
	m.set("kind", "hint")
	m.setInt("node", nodeID)
	t.memoryDoc(db.KindHint, fmt.Sprintf("artex:hint:%d", nodeID), sentence, tailFields("task", fmt.Sprint(t.taskID), "host", t.memoryScope.Host), hostEntities(t.memoryScope.Host), m)
}

// memoryRecordDigest writes a cold-digest body. A digest is a fold of already
// recorded nodes; it is written as experience so recall can surface the summary
// without expanding every member.
func (t *ToolSet) memoryRecordDigest(digestID int64, body string) {
	if currentMemoryBackend() == nil || strings.TrimSpace(body) == "" {
		return
	}
	m := meta{}
	m.set("kind", "digest")
	m.setInt("digest", digestID)
	t.memoryDoc(db.KindDigest, fmt.Sprintf("artex:digest:%d", digestID), "A summary of earlier work on this target: "+summaryClause(body), tailFields("task", fmt.Sprint(t.taskID), "host", t.memoryScope.Host), nil, m)
}

// memoryRecordLesson writes one RSI lesson (cue → action, with its evidence
// count) so a future task can recall it by meaning, not only by SQL filter.
func (t *ToolSet) memoryRecordLesson(lessonID int64, cue, action string, support int) {
	if currentMemoryBackend() == nil || strings.TrimSpace(cue) == "" {
		return
	}
	sentence := fmt.Sprintf("A lesson was extracted from closed findings: when %s, %s", sentenceClause(cue, ""), sentenceClause(action, ""))
	m := meta{}
	m.set("kind", "lesson")
	m.setInt("lesson", lessonID)
	m.set("support", fmt.Sprint(support))
	t.memoryDoc("lesson", fmt.Sprintf("artex:lesson:%d", lessonID), sentence, tailFields("support", fmt.Sprint(support)), nil, m)
}

// memoryRecordFact writes one exploration fact (record_fact) as a world or
// experience fact. Facts are the largest class of graph node, and they are the
// record a later task most needs ("what was already concluded about this host"),
// so leaving them out of the bank while writing findings and intents would make
// the bank a strictly worse memory than the graph it is meant to replace.
//
// A negative conclusion is written too, and deliberately: "not injectable" and
// "port closed" are exactly the branches a later task must not re-walk.
func (t *ToolSet) memoryRecordFact(nodeID int64, summary, detail, confidence, source, outcome string, intent int64) {
	if currentMemoryBackend() == nil || nodeID <= 0 {
		return
	}
	summary = strings.TrimSpace(summary)
	if summary == "" {
		return
	}
	host := t.memoryScope.Host
	sentence := "An exploration conclusion was recorded for " + hostOrTarget(host) + ": " + summaryClause(summary)
	if detail != "" {
		sentence += ". The detail recorded with it: " + summaryClause(detail)
	}
	if outcome != "" {
		sentence += ". Outcome: " + outcome
	}
	tail := tailFields(
		"task", fmt.Sprint(t.taskID),
		"host", host,
		"confidence", confidence,
		"source", source,
		"outcome", outcome,
	)
	m := meta{}
	m.set("kind", "fact")
	m.set("confidence", confidence)
	m.set("source", source)
	m.set("outcome", outcome)
	m.setInt("node", nodeID)
	m.setInt("intent", intent)
	t.memoryDocAt(host, db.KindFact, fmt.Sprintf("artex:fact:%d", nodeID), sentence, tail, hostEntities(host), m)
}

// assetHost resolves the host of one asset id, best effort.
func (t *ToolSet) assetHost(assetID int64) string {
	if t.as == nil || assetID <= 0 {
		return ""
	}
	assets, err := t.as.GetByIDs([]int64{assetID})
	if err != nil || len(assets) == 0 {
		return ""
	}
	a := assets[0]
	switch {
	case strings.TrimSpace(a.Domain) != "":
		return strings.TrimSpace(a.Domain)
	case strings.TrimSpace(a.IP) != "":
		return strings.TrimSpace(a.IP)
	}
	return ""
}

// ---- small text helpers ----

// sentenceClause turns a short name into a clause that reads as a sentence.
func sentenceClause(name, detail string) string {
	name = strings.TrimSpace(strings.TrimRight(strings.TrimSpace(name), "."))
	detail = strings.TrimSpace(detail)
	if detail == "" || strings.Contains(strings.ToLower(detail), strings.ToLower(name)) {
		if name == "" {
			return "an unnamed issue"
		}
		return name
	}
	if name == "" {
		return detail
	}
	return name + " (" + detail + ")"
}

// summaryClause keeps one sentence readable when the summary is itself long.
func summaryClause(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	s = strings.TrimRight(s, ".")
	if r := []rune(s); len(r) > 400 {
		s = string(r[:400]) + "…"
	}
	return s
}

func orUnknown(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "unknown"
	}
	return s
}

func hostOrTarget(host string) string {
	if host == "" {
		return "the target"
	}
	return host
}

func hostEntities(host string) []string {
	if strings.TrimSpace(host) == "" {
		return nil
	}
	return []string{host}
}

// tailFields renders "k v, k v" pairs, skipping empty values.
func tailFields(kv ...string) string {
	var parts []string
	for i := 0; i+1 < len(kv); i += 2 {
		v := strings.TrimSpace(kv[i+1])
		if v == "" {
			continue
		}
		parts = append(parts, kv[i]+" "+memclient.Redact(v))
	}
	if len(parts) == 0 {
		return ""
	}
	return strings.Join(parts, ", ") + "."
}

func shortHash(s string) string {
	sum := memclient.OperationID(s, "action")
	return strings.ReplaceAll(sum[:13], "-", "")
}
