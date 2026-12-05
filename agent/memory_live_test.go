package agent

// memory_live_test.go — the one link the unit tests cannot cover: the writer
// hooks and the reader, against a real Hindsight instance, over HTTP.
//
// Everything else is faked at the MemoryBackend interface, which proves the
// documents ARTEX builds and the requests it issues, but not that the bank
// accepts them and returns them. This test runs only when ARTEX_HINDSIGHT_URL is
// set and it is pointed at a scratch bank, because it writes real documents.
//
//	ARTEX_HINDSIGHT_URL=http://127.0.0.1:8890 \
//	ARTEX_HINDSIGHT_LIVE_BANK=artex-live-test \
//	go test ./agent/ -run Live -v
//
// It is skipped by default, so `go test ./...` on a machine with no bank stays
// green, and it refuses the production bank id outright.

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/memclient"
)

func liveClient(t *testing.T) (*memclient.Client, string) {
	t.Helper()
	base := strings.TrimSpace(os.Getenv("ARTEX_HINDSIGHT_URL"))
	bank := strings.TrimSpace(os.Getenv("ARTEX_HINDSIGHT_LIVE_BANK"))
	if base == "" || bank == "" {
		t.Skip("set ARTEX_HINDSIGHT_URL and ARTEX_HINDSIGHT_LIVE_BANK to run against a real bank")
	}
	if bank == memclient.DefaultBank {
		t.Fatalf("refusing to write to the production bank %q: set ARTEX_HINDSIGHT_LIVE_BANK to a scratch bank", bank)
	}
	c := memclient.New(base, bank, os.Getenv(memclient.EnvToken))
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err := c.EnsureBank(ctx); err != nil {
		t.Fatalf("configure the bank: %v", err)
	}
	return c, bank
}

// liveBank adapts the client to MemoryBackend the same way server.memoryBank
// does, minus the operator flags: a live test wants the real transport, not the
// deployment's gates.
type liveBank struct{ c *memclient.Client }

func (b liveBank) WriteDocuments(ctx context.Context, docs []memclient.Document) error {
	if len(docs) == 0 {
		return nil
	}
	_, err := b.c.Import(ctx, docs)
	return err
}

func (b liveBank) Recall(ctx context.Context, req memclient.RecallRequest) (memclient.RecallResponse, error) {
	return b.c.Recall(ctx, req)
}

func (b liveBank) BankID() string { return b.c.BankID }

// A finding written by the real hook must be recallable from the real bank with
// the tag set and floor the real reader uses.
func TestLiveFindingRoundTrip(t *testing.T) {
	c, _ := liveClient(t)
	SetMemoryBackend(liveBank{c: c})
	t.Cleanup(func() { SetMemoryBackend(nil) })

	host := "live-" + time.Now().UTC().Format("150405") + ".example.test"
	ts := factToolSet(t, host)
	ts.memoryRecordFinding(db.RecordFindingInput{
		TaskID:     42,
		Name:       "SQL injection in the login form",
		Summary:    "the username parameter is injectable and returned the users table",
		Severity:   "high",
		VulnClass:  "sqli",
		Confidence: "high",
	}, 900, 501)
	if err := FlushMemory(context.Background()); err != nil {
		t.Fatalf("flush: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	// Give the importer a moment to index; the write is asynchronous by design.
	deadline := time.Now().Add(45 * time.Second)
	for {
		resp, err := c.Recall(ctx, memclient.RecallRequest{
			Query:     "is the login endpoint injectable on this host",
			Budget:    "mid",
			MaxTokens: 1200,
			Types:     []string{memclient.FactWorld, memclient.FactExperience},
			Tags:      []string{"app:artex", "host:" + host},
			TagsMatch: "all_strict",
			MinScores: map[string]float64{"reranker": memoryRecallRerankerFloor},
		})
		if err != nil {
			t.Fatalf("recall: %v", err)
		}
		if len(resp.Results) > 0 {
			got := resp.Results[0].Text
			if !strings.Contains(got, "SQL injection") && !strings.Contains(got, "injectable") {
				t.Fatalf("recall returned the wrong document: %q", got)
			}
			t.Logf("recalled at reranker %.3f: %s", resp.Results[0].Scores.Reranker, got)
			// Clean up so a repeated run does not accumulate documents.
			_ = c.DeleteDocument(ctx, "artex:finding:501")
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the finding never became recallable: the write path and the read path disagree")
		}
		time.Sleep(3 * time.Second)
	}
}

// The reader must abstain against a real bank too: an unrelated query on a host
// with one document must return nothing, or every prompt gets noise.
func TestLiveRecallAbstains(t *testing.T) {
	c, _ := liveClient(t)
	SetMemoryBackend(liveBank{c: c})
	t.Cleanup(func() { SetMemoryBackend(nil) })

	host := "live-abstain-" + time.Now().UTC().Format("150405") + ".example.test"
	ts := factToolSet(t, host)
	ts.memoryRecordFinding(db.RecordFindingInput{
		TaskID:     42,
		Name:       "Open redirect on the login form",
		Summary:    "the next parameter redirects to any host",
		Severity:   "medium",
		VulnClass:  "open_redirect",
		Confidence: "high",
	}, 901, 502)
	if err := FlushMemory(context.Background()); err != nil {
		t.Fatalf("flush: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	time.Sleep(5 * time.Second)
	resp, err := c.Recall(ctx, memclient.RecallRequest{
		Query:     "kubernetes ingress tls certificate renewal procedure",
		Budget:    "mid",
		MaxTokens: 1200,
		Types:     []string{memclient.FactWorld, memclient.FactExperience},
		Tags:      []string{"app:artex", "host:" + host},
		TagsMatch: "all_strict",
		MinScores: map[string]float64{"reranker": memoryRecallRerankerFloor},
	})
	if err != nil {
		t.Fatalf("recall: %v", err)
	}
	if len(resp.Results) > 0 {
		t.Fatalf("an unrelated query returned %d hit(s), first=%q", len(resp.Results), resp.Results[0].Text)
	}
	_ = c.DeleteDocument(ctx, "artex:finding:502")
}
