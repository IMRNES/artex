package server

// llm_generate.go — in-platform AI generation entry points (evasion mutation / webshell generation).
// Reuses the platform LLM config chain: ActiveProfile → providerForProfile → streaming completion.

import (
	"context"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/Autumn-27/norma/llm"
)

// llmGenProfileID picks the LLM profile used for generation (may be given explicitly; defaults to the active profile).
func (s *Server) llmGenProfileID(requested int64) int64 {
	if requested > 0 {
		return requested
	}
	if s.m != nil && s.m.pg != nil {
		if p, err := s.m.pg.ActiveProfile(); err == nil && p != nil {
			return p.ID
		}
	}
	return 0
}

// llmGenerate is a one-shot generation (with code-fence stripping). maxTokens is sized generously for the output volume.
func (s *Server) llmGenerate(ctx context.Context, profileID int64, system, user string, maxTokens int) (string, error) {
	pid := s.llmGenProfileID(profileID)
	if pid == 0 {
		return "", fmt.Errorf("no usable generation model configured (activate an LLM profile in platform settings)")
	}
	// Pool failover: when the default/named profile returns an empty response or errors, switch to the next one in pool order
	// (observed: glm anthropic long-code generation occasionally returns an empty stream while qwen works — shared by webshell/mutation).
	ids := []int64{pid}
	if s.m != nil && s.m.pg != nil {
		if pool, perr := s.m.pg.PoolProfiles(); perr == nil {
			for _, p := range pool {
				if p.ID != pid {
					ids = append(ids, p.ID)
				}
			}
		}
	}
	var lastErr error
	for _, id := range ids {
		text, err := s.llmGenerateOne(ctx, id, system, user, maxTokens)
		if err == nil && text != "" {
			return text, nil
		}
		if err != nil {
			lastErr = err
			log.Printf("[llm] generation profile %d failed, trying pool failover: %v", id, err)
		} else {
			log.Printf("[llm] generation profile %d returned an empty response, trying pool failover", id)
		}
	}
	if lastErr != nil {
		return "", lastErr
	}
	return "", fmt.Errorf("LLM returned an empty response (all candidate profiles)")
}

// llmGenerateOne generates with a single profile (the former llmGenerate body).
func (s *Server) llmGenerateOne(ctx context.Context, pid int64, system, user string, maxTokens int) (string, error) {
	prov, cfg, ok := s.providerForProfile(pid)
	if !ok {
		return "", fmt.Errorf("generation model profile %d unavailable", pid)
	}
	// The profile's own output cap is the operator's setting and wins over the
	// caller's fallback. A reasoning model spends the cap on reasoning before any
	// text, so a caller's 4096 cut the answer mid-token and the caller then read
	// the short text as a bad model answer (#24922, #25172, #25345).
	maxTokens = collectBudget(cfg, maxTokens)
	// Hard wall-clock backstop: the norma qwen/openai compatibility layer may ignore the ctx timeout for streams with no first chunk
	// or long output (observed: skeleton mutation requests hanging for 6h+) — goroutine output + select on two channels; when the wall
	// clock fires we return an error immediately and the stuck stream goroutine is reclaimed by GC (connection closed by server/gateway).
	type genResult struct {
		text string
		err  error
	}
	done := make(chan genResult, 1)
	go func() {
		req := llm.CompletionRequest{
			System:    []string{system},
			Messages:  []llm.Message{llm.UserText(user)},
			MaxTokens: maxTokens,
		}
		var sb strings.Builder
		for ev, err := range prov.Stream(ctx, req) {
			if err != nil {
				done <- genResult{"", err}
				return
			}
			if ev.Type == llm.SETextDelta {
				sb.WriteString(ev.Text)
			}
		}
		done <- genResult{strings.TrimSpace(stripCodeFence(sb.String())), nil}
	}()
	wall := 4 * time.Minute // AI webshell ~1min; evasion skeleton mutation ~1min; 8min is the allowance
	select {
	case r := <-done:
		return r.text, r.err
	case <-time.After(wall):
		return "", fmt.Errorf("LLM generation exceeded the hard wall clock %s (stream unresponsive/stuck)", wall)
	}
}

// stripCodeFence strips ```go / ```php and similar fences.
func stripCodeFence(text string) string {
	t := strings.TrimSpace(text)
	if !strings.HasPrefix(t, "```") {
		return t
	}
	if i := strings.Index(t, "\n"); i > 0 {
		t = t[i+1:]
	} else {
		return t
	}
	if j := strings.LastIndex(t, "```"); j >= 0 {
		t = t[:j]
	}
	return strings.TrimSpace(t)
}
