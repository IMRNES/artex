package server

import (
	"context"
	"iter"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/norma/llm"
)

// stubStreamProvider replays a fixed event sequence, so a collector can be
// exercised against a reply shape the real gateway produces.
type stubStreamProvider struct {
	events []llm.StreamEvent
}

func (p stubStreamProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		for _, ev := range p.events {
			if !yield(ev, nil) {
				return
			}
		}
	}
}

func (p stubStreamProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return accumulateStreamForTest(ctx, p.Stream, req)
}

// A reply the gateway cut off at the output cap must be reported as truncation.
// Returning the partial text makes every caller's JSON parse fail with
// "unexpected EOF" or "no metric in the answer", which names the parser's
// symptom and hides the cause. Production hit this 93 times for the supervisor
// in seven days, because the upstream gateway spends the whole budget on
// reasoning_content even when the request sets thinking to disabled.
func TestStreamCollectTextReportsTruncation(t *testing.T) {
	prov := stubStreamProvider{events: []llm.StreamEvent{
		{Type: llm.SEMessageStart},
		{Type: llm.SETextDelta, Text: `{"phase":"vuln_mapping","assessment":"agent is`},
		{Type: llm.SEMessageDelta, StopReason: "max_tokens"},
		{Type: llm.SEMessageStop},
	}}
	text, err := streamCollectText(context.Background(), prov, "system", "user", 4096)
	if err == nil {
		t.Fatalf("truncated reply returned no error (text=%q)", text)
	}
	for _, want := range []string{"truncated", "4096", "max_tokens"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %q", err, want)
		}
	}
	// The partial text still comes back: a caller may want it for the log.
	if !strings.Contains(text, "vuln_mapping") {
		t.Errorf("partial text lost: %q", text)
	}
}

// A reply that ended normally must pass through unchanged, so the truncation
// check cannot make every successful call an error.
func TestStreamCollectTextPassesCompleteReply(t *testing.T) {
	want := `{"phase":"recon","assessment":"healthy","avoid":[],"next":[]}`
	prov := stubStreamProvider{events: []llm.StreamEvent{
		{Type: llm.SEMessageStart},
		{Type: llm.SETextDelta, Text: want},
		{Type: llm.SEMessageDelta, StopReason: "end_turn"},
		{Type: llm.SEMessageStop},
	}}
	text, err := streamCollectText(context.Background(), prov, "system", "user", 4096)
	if err != nil {
		t.Fatalf("complete reply failed: %v", err)
	}
	if text != want {
		t.Errorf("text = %q, want %q", text, want)
	}
}

// A provider that reports no stop reason at all (some gateways omit it) must not
// be treated as truncated: absence of the signal is not evidence of a cut-off.
func TestStreamCollectTextToleratesMissingStopReason(t *testing.T) {
	prov := stubStreamProvider{events: []llm.StreamEvent{
		{Type: llm.SEMessageStart},
		{Type: llm.SETextDelta, Text: `{"assessment":"ok"}`},
		{Type: llm.SEMessageStop},
	}}
	text, err := streamCollectText(context.Background(), prov, "system", "user", 4096)
	if err != nil {
		t.Fatalf("reply without a stop reason failed: %v", err)
	}
	if text != `{"assessment":"ok"}` {
		t.Errorf("text = %q", text)
	}
}

// collectBudget must take the operator's cap from the profile, and fall back
// only when the profile sets none. The hardcoded 4096 used to override a
// profile configured for 64000, and a reasoning model spent the whole 4096 on
// reasoning_content before writing any text: production rows #24922, #25172 and
// #25345 carried 11138-17409 characters of reasoning against 0-5596 of text and
// were cut mid-token.
func TestCollectBudgetFollowsProfileCap(t *testing.T) {
	if got := collectBudget(agent.Config{MaxTokens: 64000}, defaultCollectMaxTokens); got != 64000 {
		t.Errorf("profile cap 64000 gave budget %d; the operator's setting must win", got)
	}
	if got := collectBudget(agent.Config{}, defaultCollectMaxTokens); got != defaultCollectMaxTokens {
		t.Errorf("no profile cap gave budget %d, want the fallback %d", got, defaultCollectMaxTokens)
	}
	if got := collectBudget(agent.Config{MaxTokens: 1500}, closedJudgeMaxTokens); got != 1500 {
		t.Errorf("a profile cap below the fallback must still win, got %d", got)
	}
}
