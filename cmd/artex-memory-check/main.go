// Command artex-memory-check runs the phase-0 gate of
// docs/hindsight-memory-plan.md §8: it proves that the configured Hindsight bank
// is a zero-LLM bank before ARTEX is allowed to write to it.
//
// The gate is a separate command on purpose. §8 fase 0 says the bank must be
// proven with a probe document and then the probe bank deleted, and §"Jangan
// pernah probe di bank produksi" forbids doing that against the bank ARTEX
// writes to. This command therefore refuses to import anything unless -probe is
// given, and it refuses to use the default bank id together with -probe.
//
// Usage:
//
//	ARTEX_HINDSIGHT_URL=http://127.0.0.1:8890 artex-memory-check -bank artex
//	ARTEX_HINDSIGHT_URL=http://127.0.0.1:8890 artex-memory-check -bank artex-probe -probe
//	ARTEX_HINDSIGHT_URL=http://127.0.0.1:8890 artex-memory-check -bank artex-probe -probe -delete
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/Autumn-27/artex/memclient"
)

func main() {
	var (
		bankID  = flag.String("bank", memclient.DefaultBank, "bank id to check")
		probe   = flag.Bool("probe", false, "import a probe document and check recall against it (never use this on a production bank)")
		del     = flag.Bool("delete", false, "delete the probe document after the gate (only with -probe)")
		timeout = flag.Duration("timeout", 2*time.Minute, "overall timeout")
	)
	flag.Parse()

	if err := run(*bankID, *probe, *del, *timeout); err != nil {
		fmt.Fprintf(os.Stderr, "gate FAILED: %v\n", err)
		os.Exit(1)
	}
	fmt.Println("gate PASSED")
}

func run(bankID string, probe, del bool, timeout time.Duration) error {
	base := strings.TrimSpace(os.Getenv(memclient.EnvURL))
	if base == "" {
		return fmt.Errorf("%s is not set: point it at the Hindsight instance", memclient.EnvURL)
	}
	if probe && bankID == memclient.DefaultBank {
		return fmt.Errorf("-probe refuses the production bank %q: run the probe on a separate bank and delete it afterwards", memclient.DefaultBank)
	}
	if del && !probe {
		return fmt.Errorf("-delete needs -probe: it only removes the probe document")
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	c := memclient.New(base, bankID, os.Getenv(memclient.EnvToken))
	fmt.Printf("bank %q at %s\n", bankID, base)

	// Criterion 1: the bank is configured as a chunks bank and ARTEX can read
	// the configuration back. A bank whose extraction mode is not "chunks"
	// starts a generative call per document, which is the whole cost model this
	// design exists to avoid (§2, §3.3).
	if err := c.EnsureBank(ctx); err != nil {
		return fmt.Errorf("configure the bank: %w", err)
	}
	cfg, err := c.Config(ctx)
	if err != nil {
		return fmt.Errorf("read the bank config: %w", err)
	}
	if err := memclient.VerifyConfig(cfg); err != nil {
		return err
	}
	fmt.Printf("  config: extraction=%s observations=%v consolidation=%v rerank=%v chunk=%d\n",
		cfg.RetainExtractionMode, cfg.EnableObservations, cfg.EnableAutoConsolidation, cfg.EnableReranking, cfg.RetainChunkSize)

	if probe {
		docID, err := probeGate(ctx, c)
		if err != nil {
			return err
		}
		if del {
			// Only after the operation completed: deleting an in-flight write
			// reports "Document not found" and the document appears anyway (§6.5).
			if err := c.DeleteDocument(ctx, docID); err != nil {
				return fmt.Errorf("delete the probe document %s: %w", docID, err)
			}
			fmt.Printf("  probe document %s deleted\n", docID)
		}
	}

	// Criterion: no observation and no consolidation ever ran on this bank.
	// "pending_consolidation" is deliberately not checked: it never reaches zero
	// even on a bank that never consolidates (§3.4).
	stats, err := c.Stats(ctx)
	if err != nil {
		return fmt.Errorf("read bank stats: %w", err)
	}
	if stats.TotalObservations != 0 {
		return fmt.Errorf("bank has %d observations: consolidation ran, so the bank is not zero-LLM", stats.TotalObservations)
	}
	if stats.LastConsolidatedAt != nil && strings.TrimSpace(*stats.LastConsolidatedAt) != "" {
		return fmt.Errorf("bank reports last_consolidated_at=%s: consolidation ran", *stats.LastConsolidatedAt)
	}
	fmt.Printf("  stats: documents=%d nodes=%d observations=%d last_consolidated=none\n",
		stats.TotalDocuments, stats.TotalNodes, stats.TotalObservations)

	// Criterion: the model audit log holds only embedding and rerank calls.
	reqs, err := c.LLMRequests(ctx, 500)
	if err != nil {
		return fmt.Errorf("read the model audit log: %w", err)
	}
	if err := memclient.VerifyNoGenerativeCalls(reqs); err != nil {
		return err
	}
	scopes := map[string]int{}
	for _, r := range reqs {
		scopes[r.Scope]++
	}
	fmt.Printf("  model calls: %v (only embedding/rerank are allowed)\n", scopes)
	return nil
}

// probeGate imports one document holding a finding and an action, then proves
// the facts became recallable units, that the text is intact, that a nonsense
// query abstains, and that a tag filter isolates the task. It returns the probe
// document id.
func probeGate(ctx context.Context, c *memclient.Client) (string, error) {
	docID := "artex:probe:" + time.Now().UTC().Format("20060102T150405")
	finding := "A high-severity SQL injection was confirmed on the POST /api/login endpoint of probe.example.com: " +
		"the id parameter is injectable. Probe document, task 1, host probe.example.com, vulnclass sqli, severity high."
	action := "The agent ran sqlmap against the POST /api/login endpoint of probe.example.com: the database user was extracted."
	docs := []memclient.Document{
		{
			ID:           docID,
			OriginalText: finding + "\n" + action,
			RetainParams: memclient.RetainParams{Context: "ARTEX probe document for the phase-0 gate", ResolveEntities: true},
			Tags:         []string{"app:artex", "kind:probe"},
			Chunks:       []memclient.Chunk{{ChunkIndex: 0, ChunkText: finding + "\n" + action}},
			Facts: []memclient.Fact{
				{Text: finding, FactType: memclient.FactWorld, ChunkIndex: 0, Context: "ARTEX probe finding",
					Tags: []string{"app:artex", "kind:probe"}, Metadata: map[string]string{"kind": "finding", "host": "probe.example.com"}},
				{Text: action, FactType: memclient.FactExperience, ChunkIndex: 0, Context: "ARTEX probe action",
					Tags: []string{"app:artex", "kind:probe"}, Metadata: map[string]string{"kind": "action", "host": "probe.example.com"}},
			},
		},
	}
	res, err := c.Import(ctx, docs)
	if err != nil {
		return docID, fmt.Errorf("import the probe document: %w", err)
	}
	if res.FactsImported < 2 {
		return docID, fmt.Errorf("probe imported %d facts, want 2: the document would be invisible to recall (§4.4)", res.FactsImported)
	}
	fmt.Printf("  probe: imported %d documents / %d facts\n", res.DocumentsImported, res.FactsImported)

	// Facts landed: the document must report two memory units. This is the
	// check that catches a "ghost" document — imported, listed, never recalled
	// (§4.4). The bank's /stats counters are not usable for this: a bank with a
	// listed document still reports total_documents: 0.
	stored, err := c.Document(ctx, docID)
	if err != nil {
		return docID, fmt.Errorf("read back the probe document: %w", err)
	}
	if stored.MemoryUnitCount != 2 {
		return docID, fmt.Errorf("probe document reports memory_unit_count=%d, want 2: the facts did not become recallable units", stored.MemoryUnitCount)
	}
	// Text integrity: the stored original text is what was sent, byte for byte.
	// A chunker that re-wrote it would change what a recall hit quotes.
	if stored.OriginalText != "" && stored.OriginalText != finding+"\n"+action {
		return docID, fmt.Errorf("stored original_text differs from what was sent (%d vs %d chars)", len(stored.OriginalText), len(finding)+1+len(action))
	}
	fmt.Printf("  probe document: %d chars, %d memory units\n", stored.Chars(), stored.MemoryUnitCount)

	// Granularity: the finding is recalled on its own, not glued to the action.
	hit, err := recallOne(ctx, c, "is the login endpoint injectable", []string{"app:artex", "kind:probe"})
	if err != nil {
		return docID, err
	}
	if !strings.Contains(hit.Text, "SQL injection") {
		return docID, fmt.Errorf("probe recall did not return the finding: %q", snippet(hit.Text))
	}
	if strings.Contains(hit.Text, "sqlmap") {
		return docID, fmt.Errorf("probe recall returned finding and action glued together: %q", snippet(hit.Text))
	}
	fmt.Printf("  probe recall: %s\n", snippet(hit.Text))

	// Text integrity: the stored text is the text that was sent, not a
	// re-chunked or re-written version.
	if hit.DocumentID != docID {
		return docID, fmt.Errorf("probe recall returned document %q, want %q", hit.DocumentID, docID)
	}

	// Abstention: a nonsense query must return nothing. A bank that answers
	// everything turns noise into apparent evidence.
	if _, err := recallOne(ctx, c, "the colour of the second moon of a fictional planet", []string{"app:artex", "kind:probe"}); err == nil {
		return docID, fmt.Errorf("a nonsense query returned a hit: the reranker floor is not abstaining (§5.3)")
	} else if !isNoHit(err) {
		return docID, err
	}

	// Isolation: a tag nobody wrote must match nothing.
	if _, err := recallOne(ctx, c, "is the login endpoint injectable", []string{"app:artex", "task:999999"}); err == nil {
		return docID, fmt.Errorf("a foreign task tag returned a hit: tags_match is not all_strict (§5.5)")
	} else if !isNoHit(err) {
		return docID, err
	}
	return docID, nil
}

type noHit struct{}

func (noHit) Error() string { return "no results" }

func isNoHit(err error) bool { _, ok := err.(noHit); return ok }

// recallOne runs one recall and returns the first hit, or a noHit error when
// the bank abstained.
func recallOne(ctx context.Context, c *memclient.Client, query string, tags []string) (memclient.RecallHit, error) {
	resp, err := c.Recall(ctx, memclient.RecallRequest{
		Query:     query,
		Types:     []string{memclient.FactWorld, memclient.FactExperience},
		Budget:    "low",
		MaxTokens: 800,
		Tags:      memclient.SortedTags(tags),
		TagsMatch: "all_strict",
		MinScores: map[string]float64{"reranker": 0.45},
		Include:   &memclient.IncludeOptions{Chunks: &memclient.ChunkIncludeOptions{MaxTokens: 600}},
	})
	if err != nil {
		return memclient.RecallHit{}, fmt.Errorf("recall %q: %w", query, err)
	}
	if len(resp.Results) == 0 {
		return memclient.RecallHit{}, noHit{}
	}
	return resp.Results[0], nil
}

func snippet(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 120 {
		return s[:120] + "…"
	}
	return s
}
