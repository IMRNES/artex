package server

// memory_bank.go — installs the Hindsight bank as the agent package's memory
// backend, per docs/hindsight-memory-plan.md §8 fase 1–2.
//
// The bank is a side channel. Nothing in ARTEX reads a decision from it: the
// exploration graph stays the source of truth (§11), and a bank that is down,
// slow or misconfigured changes nothing except that recall returns nothing.
//
// Two independent stages, both off unless switched on:
//
//	writer  ARTEX_HINDSIGHT_URL + ARTEX_HINDSIGHT_WRITE=on
//	reader  ARTEX_HINDSIGHT_URL + ARTEX_HINDSIGHT_RECALL=on
//
// ARTEX_HINDSIGHT_OFF=on is the master rollback (§10): both stages stop without
// touching anything else, and no request reaches the bank.

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/memclient"
)

// memoryBank adapts *memclient.Client to agent.MemoryBackend and gates each
// stage on its own flag, so the writer can run without the reader (phase 1) and
// the reader can be switched off for an A/B measurement without stopping writes
// (§10).
type memoryBank struct {
	client *memclient.Client
	write  bool
	recall bool
}

// WriteDocuments implements agent.MemoryBackend. A write is dropped, not
// queued for retry: re-importing re-embeds every fact at full cost, and the
// graph still holds the record (§4.7).
func (b *memoryBank) WriteDocuments(ctx context.Context, docs []memclient.Document) error {
	if b == nil || b.client == nil || !b.write {
		return nil
	}
	res, err := b.client.Import(ctx, docs)
	if err != nil {
		return err
	}
	if res.DocumentsSkipped > 0 {
		slog.Debug("[memory] bank skipped documents", "skipped", res.DocumentsSkipped, "imported", res.DocumentsImported)
	}
	return nil
}

// Recall implements agent.MemoryBackend. When the reader is off the answer is
// an empty result, never an error: recall_memory must read as "nothing
// remembered", which is a legitimate answer, not as a broken tool.
func (b *memoryBank) Recall(ctx context.Context, req memclient.RecallRequest) (memclient.RecallResponse, error) {
	if b == nil || b.client == nil || !b.recall {
		return memclient.RecallResponse{}, nil
	}
	return b.client.Recall(ctx, req)
}

// BankID implements agent.MemoryBackend.
func (b *memoryBank) BankID() string {
	if b == nil || b.client == nil {
		return ""
	}
	return b.client.BankID
}

// RecallEnabled implements agent.RecallGate, which the tool registry reads to
// decide whether recall_memory is offered at all. A tool that is present but
// always answers "not configured" wastes a turn and teaches the model the wrong
// lesson about the target.
func (b *memoryBank) RecallEnabled() bool { return b != nil && b.client != nil && b.recall }

var memoryBankOnce sync.Once

// InstallMemoryBank wires the bank from the environment. It is safe to call
// with no configuration: every stage defaults to off, and the process behaves
// exactly as it did before this file existed.
//
// The bank is verified once at startup, and a bank that is not a zero-LLM bank
// is refused rather than used: an extraction mode other than "chunks" would
// start a generative call per document, which is the whole cost model this
// design exists to avoid (§2, §3.3).
func (s *Server) InstallMemoryBank(ctx context.Context) {
	memoryBankOnce.Do(func() {
		if memclient.Disabled() {
			slog.Info("[memory] ARTEX_HINDSIGHT_OFF is set: the memory bank is disabled")
			return
		}
		client := memclient.FromEnv()
		if client == nil {
			// No URL: the feature is simply not configured. This is the default,
			// so it is logged at debug, not as a warning.
			slog.Debug("[memory] no ARTEX_HINDSIGHT_URL: cross-task memory is off")
			return
		}
		write := memclient.WriteEnabled()
		recall := memclient.RecallEnabled()
		if !write && !recall {
			slog.Info("[memory] bank configured but both stages are off", "bank", client.BankID, "hint", memoryEnvHelp())
			return
		}
		if write {
			// Create-or-update with the §3.1 recipe, then prove the result has no
			// LLM path left. A failure here disables the writer instead of
			// failing the start: memory is not worth refusing to boot over.
			if err := client.EnsureBank(ctx); err != nil {
				slog.Warn("[memory] could not configure the bank; the writer stays off", "bank", client.BankID, "err", err)
				write = false
			} else if cfg, err := client.Config(ctx); err != nil {
				slog.Warn("[memory] could not read back the bank config; the writer stays off", "bank", client.BankID, "err", err)
				write = false
			} else if err := memclient.VerifyConfig(cfg); err != nil {
				slog.Warn("[memory] refusing to write to a bank that is not a zero-LLM bank", "bank", client.BankID, "err", err)
				write = false
			}
		}
		if !write && !recall {
			return
		}
		agent.SetMemoryBackend(&memoryBank{client: client, write: write, recall: recall})
		slog.Info("[memory] cross-task memory bank attached",
			"bank", client.BankID, "url", redactBankURL(client.BaseURL), "writer", write, "reader", recall)
	})
}

// memoryScopeForTask resolves the tag scope of a task's memory documents. It
// delegates to the one implementation the engine's settle hook also uses, so a
// document written by one side is always visible to a recall issued by the other.
func (s *Server) memoryScopeForTask(t *Task) ([]int64, string) {
	if s == nil || s.m == nil {
		return nil, ""
	}
	return taskMemoryScope(s.m, t)
}

// taskMemoryScopeFn adapts memoryScopeForTask to the per-run resolver shape the
// planner and worker take. The resolver is called on every run, not captured, so
// a company or scope added mid-task is reflected without rebuilding the bundle.
func (s *Server) taskMemoryScopeFn(t *Task) func() ([]int64, string) {
	return func() ([]int64, string) { return s.memoryScopeForTask(t) }
}

// FlushMemory pushes the queued memory documents and waits, bounded. Called at
// shutdown so the last findings of a run reach the bank; a failure is logged.
func (s *Server) FlushMemory() {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	flushMemoryOnShutdown(ctx)
}

// redactBankURL keeps the host, drops everything else: a configured URL can
// carry a token in its userinfo or query.
func redactBankURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if i := strings.IndexAny(raw, "?#"); i >= 0 {
		raw = raw[:i]
	}
	if at := strings.LastIndex(raw, "@"); at >= 0 {
		raw = raw[:strings.Index(raw, "://")+3] + raw[at+1:]
	}
	return raw
}

// flushMemoryOnShutdown pushes the last queued documents before the process
// exits. The writer is fire-and-forget during a task, so a task that ends in
// the same second as a finding would otherwise lose that finding's document.
func flushMemoryOnShutdown(ctx context.Context) {
	if !agent.MemoryEnabled() {
		return
	}
	fctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if err := agent.FlushMemory(fctx); err != nil {
		slog.Warn("[memory] final bank flush failed", "err", err)
	}
}

// memoryEnvHelp is the operator-facing list of variables, printed when the bank
// is configured but neither stage is on: the commonest mistake is setting only
// the URL and expecting memory to work.
func memoryEnvHelp() string {
	names := []string{memclient.EnvURL, memclient.EnvBank, memclient.EnvToken, memclient.EnvWrite, memclient.EnvRecall, memclient.EnvOff}
	return fmt.Sprintf("memory bank variables: %s (bank defaults to %q)", strings.Join(names, ", "), memclient.DefaultBank)
}
