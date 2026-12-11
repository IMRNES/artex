package agent

import (
	"context"
	"encoding/json"
	"iter"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

type captureAuditReqLLM struct {
	mu   sync.Mutex
	reqs []llm.CompletionRequest
}

func (p *captureAuditReqLLM) record(req llm.CompletionRequest) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.reqs = append(p.reqs, req)
}

func (p *captureAuditReqLLM) Complete(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.record(req)
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("ok")}}, "end_turn", llm.Usage{}, nil
}

func (p *captureAuditReqLLM) Stream(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.record(req)
	return func(yield func(llm.StreamEvent, error) bool) {
		yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "ok"}, nil)
		yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
	}
}

func (p *captureAuditReqLLM) toolSet() map[string]bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := map[string]bool{}
	if len(p.reqs) == 0 {
		return out
	}
	for _, t := range p.reqs[0].Tools {
		out[t.Name] = true
	}
	return out
}

func (p *captureAuditReqLLM) systemText() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.reqs) == 0 {
		return ""
	}
	return strings.Join(p.reqs[0].System, "\n\n")
}

func TestCodeAuditWiringInPlannerAndWorker(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("codeaudit wiring", "audit source", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	ts := d.Exploration(task.ExplorationID)
	payload, _ := json.Marshal(map[string]any{"summary": "audit controller"})
	intentID, err := ts.AddNode(db.KindIntent, map[string]any{"summary": "audit controller"}, 0, "running", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}

	SetAuditModeResolver(func(tid int64) bool { return tid == task.ID })
	t.Cleanup(func() { SetAuditModeResolver(nil) })

	// Worker in audit mode: strips Bash/WebFetch/dns_lookup/tls_inspect/waf_detect, keeps LS/Glob/Grep/Read/record_fact/report_finding.
	wProv := &captureAuditReqLLM{}
	w := NewWorker(wProv, "test-model", t.TempDir(), nil, 0, 1)
	w.SetWebSearch(WebSearchOpts{Enabled: true, Backend: "ddgs"})
	_, _, err = w.Execute(t.Context(), "work#1", task.ID, nil, ts, &db.Node{ID: intentID, Payload: payload}, nil, nil, nil, nil)
	if err != nil {
		t.Fatalf("worker execute: %v", err)
	}
	wTools := wProv.toolSet()
	for _, denied := range []string{"Bash", "WebFetch", "web_search", "dns_lookup", "tls_inspect", "waf_detect", "ingest_scan_output"} {
		if wTools[denied] {
			t.Errorf("audit worker must not expose %q", denied)
		}
	}
	for _, want := range []string{"Read", "LS", "Glob", "Grep", "record_fact", "report_finding"} {
		if !wTools[want] {
			t.Errorf("audit worker missing %q", want)
		}
	}
	wSys := wProv.systemText()
	if !strings.Contains(wSys, "Source-audit mode") || !strings.Contains(wSys, "tasks/") {
		t.Errorf("audit worker system prompt missing audit block")
	}

	// Planner in audit mode: strips Bash/WebFetch/dns_lookup/tls_inspect/waf_detect, injects auditSystemBlock.
	pProv := &captureAuditReqLLM{}
	p := NewPlanner(pProv, "test-model", t.TempDir(), nil, 0, 1)
	p.SetWebSearch(WebSearchOpts{Enabled: true, Backend: "ddgs"})
	_, _, _ = p.Plan(t.Context(), task.ID, nil, ts, "audit source", nil, nil, nil)
	pTools := pProv.toolSet()
	for _, denied := range []string{"Bash", "WebFetch", "web_search", "dns_lookup", "tls_inspect", "waf_detect"} {
		if pTools[denied] {
			t.Errorf("audit planner must not expose %q", denied)
		}
	}
	for _, want := range []string{"Read", "LS", "Glob", "Grep", "add_intent", "prove_goal"} {
		if !pTools[want] {
			t.Errorf("audit planner missing %q", want)
		}
	}
	if !strings.Contains(pProv.systemText(), "Source-audit mode") {
		t.Errorf("audit planner system prompt missing audit block")
	}
}
