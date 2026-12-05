package agent

// memory_test.go — the write path's invariants, checked without a bank.
//
// Every rule here is one the plan measured and then had to defend against: a
// document without facts is imported and never returned (§4.4), a keyword dump
// scores ~0 on the reranker (§5.4), a bool in metadata is a 400 (§4.6), and a
// credential that reaches the bank cannot be taken back (§6.3).

import (
	"context"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/memclient"
)

// fakeMemory collects what the writer would have sent.
type fakeMemory struct {
	docs   []memclient.Document
	recall []memclient.RecallRequest
	bank   string
	read   bool
}

func (f *fakeMemory) WriteDocuments(_ context.Context, docs []memclient.Document) error {
	f.docs = append(f.docs, docs...)
	return nil
}

func (f *fakeMemory) Recall(_ context.Context, req memclient.RecallRequest) (memclient.RecallResponse, error) {
	f.recall = append(f.recall, req)
	return memclient.RecallResponse{}, nil
}

func (f *fakeMemory) BankID() string { return f.bank }

func (f *fakeMemory) RecallEnabled() bool { return f.read }

// withFakeMemory installs a backend for one test and flushes what the hooks
// queued, so the assertions see documents rather than a pending map.
func withFakeMemory(t *testing.T) *fakeMemory {
	t.Helper()
	f := &fakeMemory{bank: "test-bank", read: true}
	SetMemoryBackend(f)
	t.Cleanup(func() {
		SetMemoryBackend(nil)
		taskMemoryWriter.mu.Lock()
		taskMemoryWriter.pending = map[string]memclient.Document{}
		taskMemoryWriter.order = nil
		taskMemoryWriter.mu.Unlock()
	})
	return f
}

func drainMemory(t *testing.T, f *fakeMemory) []memclient.Document {
	t.Helper()
	if err := FlushMemory(context.Background()); err != nil {
		t.Fatalf("flush: %v", err)
	}
	out := f.docs
	f.docs = nil
	return out
}

func TestMemoryFindingDocumentIsOneValidFact(t *testing.T) {
	f := withFakeMemory(t)
	ts := &ToolSet{taskID: 42}
	ts.SetMemoryScope([]int64{7}, "Shop.Example.COM")

	ts.memoryRecordFinding(db.RecordFindingInput{
		TaskID:     42,
		Name:       "SQL injection in the login form",
		Summary:    "the id parameter is injectable",
		Severity:   "high",
		VulnClass:  "sqli",
		Confidence: "high",
	}, 900, 501)

	docs := drainMemory(t, f)
	if len(docs) != 1 {
		t.Fatalf("got %d documents, want 1", len(docs))
	}
	d := docs[0]
	if d.ID != "artex:finding:501" {
		t.Errorf("document id = %q, want artex:finding:501", d.ID)
	}
	// §4.4: a document without facts imports and is then invisible.
	if len(d.Facts) != 1 {
		t.Fatalf("got %d facts, want exactly 1", len(d.Facts))
	}
	fact := d.Facts[0]
	if fact.FactType != memclient.FactWorld {
		t.Errorf("fact_type = %q, want world for a finding", fact.FactType)
	}
	// §5.4: the fact must read as a sentence, not a keyword dump.
	if !strings.HasPrefix(fact.Text, "A high-severity sqli was confirmed on") {
		t.Errorf("fact is not a sentence: %q", fact.Text)
	}
	if !strings.Contains(fact.Text, "Shop.Example.COM") {
		t.Errorf("fact does not name the host: %q", fact.Text)
	}
	// The chunk is the fact itself, so a hit needs no re-parsing.
	if len(d.Chunks) != 1 || d.Chunks[0].ChunkText != fact.Text {
		t.Errorf("chunk does not mirror the fact")
	}
	// §4.6: every metadata value is a string.
	for k, v := range fact.Metadata {
		if strings.TrimSpace(v) == "" {
			t.Errorf("metadata %q is empty", k)
		}
	}
	if fact.Metadata["task"] != "42" || fact.Metadata["severity"] != "high" {
		t.Errorf("metadata lost a field: %#v", fact.Metadata)
	}
	// Both arrays the importer types as required must be present, not null.
	if fact.CausalRelations == nil {
		t.Error("causal_relations is nil: the importer rejects the document")
	}
	if err := d.Validate(); err != nil {
		t.Fatalf("document would be rejected: %v", err)
	}
}

// A host tag is the one filter a recall uses to stay on target, so the writer
// and the reader must agree on its case: the reader lowercases, and a document
// tagged "host:Shop.Example.COM" is invisible to a recall for that host.
func TestMemoryHostTagMatchesRecallCase(t *testing.T) {
	f := withFakeMemory(t)
	ts := &ToolSet{taskID: 42}
	ts.SetMemoryScope([]int64{7}, "Shop.Example.COM")

	ts.memoryRecordFinding(db.RecordFindingInput{TaskID: 42, Name: "open redirect", Severity: "low"}, 901, 502)
	docs := drainMemory(t, f)
	if len(docs) != 1 {
		t.Fatalf("got %d documents, want 1", len(docs))
	}
	var wrote string
	for _, tag := range docs[0].Tags {
		if strings.HasPrefix(tag, "host:") {
			wrote = tag
		}
	}
	if wrote != "host:shop.example.com" {
		t.Fatalf("document tag = %q, want host:shop.example.com", wrote)
	}

	// The reader builds its filter from the same host.
	tags, match := ts.memoryRecallTags("company", "Shop.Example.COM")
	if match != "all_strict" {
		t.Errorf("tags_match = %q, want all_strict: \"any\" also matches untagged rows (§5.5)", match)
	}
	found := false
	for _, tag := range tags {
		if tag == wrote {
			found = true
		}
	}
	if !found {
		t.Errorf("recall filter %v does not include the document tag %q: the write is unreadable", tags, wrote)
	}
}

// A finding resolved from an asset knows its host before the run scope does.
// Without a host tag that document is invisible to a host-filtered recall, so
// memoryDocAt lets the caller supply one.
func TestMemoryDocumentUsesCallerHostWhenScopeHasNone(t *testing.T) {
	f := withFakeMemory(t)
	ts := &ToolSet{taskID: 43}
	ts.SetMemoryScope(nil, "")

	ts.memoryDocAt("Reports.Example.COM", db.KindFinding, "artex:finding:503",
		"An exposed .git directory was confirmed on reports.example.com.", "", []string{"Reports.Example.COM"}, meta{})
	docs := drainMemory(t, f)
	if len(docs) != 1 {
		t.Fatalf("got %d documents, want 1", len(docs))
	}
	if err := docs[0].Validate(); err != nil {
		t.Fatalf("document is invalid: %v", err)
	}
	var tag string
	for _, got := range docs[0].Tags {
		if strings.HasPrefix(got, "host:") {
			tag = got
		}
	}
	if tag != "host:reports.example.com" {
		t.Errorf("host tag = %q, want host:reports.example.com", tag)
	}
}

// A document with no host at all is still valid; it just carries no host tag.
func TestMemoryDocumentWithoutHostIsValid(t *testing.T) {
	f := withFakeMemory(t)
	ts := &ToolSet{taskID: 48}
	ts.SetMemoryScope(nil, "")

	ts.memoryDoc(db.KindFact, "artex:fact:1", "A directory listing was found on the target.", "", nil, meta{})
	docs := drainMemory(t, f)
	if len(docs) != 1 {
		t.Fatalf("got %d documents, want 1", len(docs))
	}
	if err := docs[0].Validate(); err != nil {
		t.Fatalf("document without a host is invalid: %v", err)
	}
	for _, got := range docs[0].Tags {
		if strings.HasPrefix(got, "host:") {
			t.Errorf("unexpected host tag %q for a document with no host", got)
		}
	}
}

// §6.3: everything is redacted in-process before it leaves, because the bank's
// own rule lets a 40-character AWS secret through untouched.
func TestMemoryRedactsBeforeSending(t *testing.T) {
	f := withFakeMemory(t)
	ts := &ToolSet{taskID: 44}
	ts.SetMemoryScope(nil, "shop.example.com")

	const secret = "AKIAIOSFODNN7EXAMPLE"
	ts.memoryRecordFinding(db.RecordFindingInput{
		TaskID:   44,
		Name:     "leaked key " + secret,
		Summary:  "the page exposes an access key " + secret,
		Severity: "critical",
	}, 903, 504)

	docs := drainMemory(t, f)
	if len(docs) != 1 {
		t.Fatalf("got %d documents, want 1", len(docs))
	}
	d := docs[0]
	for _, blob := range []string{d.OriginalText, d.Facts[0].Text, d.RetainParams.Context} {
		if strings.Contains(blob, secret) {
			t.Errorf("secret survived into the bank: %q", blob)
		}
	}
	if !strings.Contains(d.Facts[0].Text, "[REDACTED:") {
		t.Errorf("no redaction marker in the fact: %q", d.Facts[0].Text)
	}
}

// Re-recording the same object must replace the queued copy, not add a second
// document: one document per object, update_mode replace (§6.1).
func TestMemoryRewritesReplaceQueuedDocument(t *testing.T) {
	f := withFakeMemory(t)
	ts := &ToolSet{taskID: 45}
	ts.SetMemoryScope(nil, "shop.example.com")

	ts.memoryRecordFinding(db.RecordFindingInput{TaskID: 45, Name: "first", Severity: "low"}, 904, 505)
	ts.memoryRecordFinding(db.RecordFindingInput{TaskID: 45, Name: "second", Severity: "high"}, 904, 505)

	docs := drainMemory(t, f)
	if len(docs) != 1 {
		t.Fatalf("got %d documents for one finding, want 1", len(docs))
	}
	if !strings.Contains(docs[0].Facts[0].Text, "second") {
		t.Errorf("the queued copy was not replaced: %q", docs[0].Facts[0].Text)
	}
}

// A bank that is down must not change a tool's outcome (§11): the write is a
// side channel, and with no backend installed every hook is a no-op.
func TestMemoryHooksAreNoOpsWithoutBackend(t *testing.T) {
	SetMemoryBackend(nil)
	ts := &ToolSet{taskID: 46}
	ts.SetMemoryScope(nil, "shop.example.com")

	ts.memoryRecordFinding(db.RecordFindingInput{TaskID: 46, Name: "x", Severity: "low"}, 905, 506)
	ts.memoryRecordAction("sqlmap", "ran sqlmap", "injectable")
	ts.memoryRecordHint(506, "the admin branch needs credentials")
	NoteDigest(46, nil, "", 1, "body")

	if err := FlushMemory(context.Background()); err != nil {
		t.Fatalf("flush without a backend returned %v, want nil", err)
	}
	taskMemoryWriter.mu.Lock()
	pending := len(taskMemoryWriter.pending)
	taskMemoryWriter.mu.Unlock()
	if pending != 0 {
		t.Errorf("%d documents were queued with no backend installed", pending)
	}
}

// The tool is only offered when the reader stage is on: a tool that always
// answers "not configured" wastes a turn and teaches the wrong lesson.
func TestMemoryRecallAvailabilityFollowsReaderStage(t *testing.T) {
	SetMemoryBackend(nil)
	if MemoryRecallAvailable() {
		t.Error("recall is available with no backend installed")
	}

	off := &fakeMemory{bank: "b"}
	SetMemoryBackend(off)
	if MemoryRecallAvailable() {
		t.Error("recall is available while the reader stage is off")
	}

	SetMemoryBackend(&fakeMemory{bank: "b", read: true})
	if !MemoryRecallAvailable() {
		t.Error("recall is unavailable while the reader stage is on")
	}
	SetMemoryBackend(nil)
}

// §6.4: the bank's chunker cuts mid-sentence, so a document must arrive
// pre-split. A body over the limit keeps its full text as the fact and splits
// only the chunks.
func TestMemoryLongBodyIsPreSplit(t *testing.T) {
	f := withFakeMemory(t)
	ts := &ToolSet{taskID: 49}
	ts.SetMemoryScope(nil, "shop.example.com")

	body := strings.Repeat("The endpoint returned the same header on every probe. ", 200)
	ts.memoryDoc(db.KindDigest, "artex:digest:9", body, "", nil, meta{})
	docs := drainMemory(t, f)
	if len(docs) != 1 {
		t.Fatalf("got %d documents, want 1", len(docs))
	}
	d := docs[0]
	if len(d.Chunks) < 2 {
		t.Fatalf("got %d chunk(s) for a %d-char body: the bank's chunker would cut it", len(d.Chunks), len(d.OriginalText))
	}
	for _, c := range d.Chunks {
		if n := memclient.EscapedLen(c.ChunkText); n > memclient.FactMaxChars {
			t.Errorf("chunk %d is %d escaped chars, over the %d limit", c.ChunkIndex, n, memclient.FactMaxChars)
		}
	}
	if d.Facts[0].Text != d.OriginalText {
		t.Error("the fact must keep the whole text; only the chunks are split")
	}
	if err := d.Validate(); err != nil {
		t.Fatalf("document would be rejected: %v", err)
	}
}

// A lesson is written as experience, not world: it is about what an agent
// learned, and only findings and facts claim something about the target.
func TestMemoryLessonIsExperience(t *testing.T) {
	f := withFakeMemory(t)
	ts := &ToolSet{taskID: 47}
	ts.SetMemoryScope(nil, "shop.example.com")

	ts.memoryRecordLesson(11, "the login form rejects sqlmap's default payload", "use --tamper=space2comment", 3)
	docs := drainMemory(t, f)
	if len(docs) != 1 {
		t.Fatalf("got %d documents, want 1", len(docs))
	}
	if got := docs[0].Facts[0].FactType; got != memclient.FactExperience {
		t.Errorf("lesson fact_type = %q, want experience", got)
	}
	if !strings.Contains(docs[0].Facts[0].Text, "A lesson was extracted") {
		t.Errorf("lesson is not a sentence: %q", docs[0].Facts[0].Text)
	}
}
