package agent

import (
	"context"
	"encoding/json"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

type fakeMultiHookRunner struct {
	blockTool string
	postCalls atomic.Int32
}

func (h *fakeMultiHookRunner) PreToolUse(_ context.Context, name string, _ []byte) (bool, string, []byte) {
	if name == h.blockTool {
		return true, "blocked by hook: " + name, nil
	}
	return false, "", nil
}

func (h *fakeMultiHookRunner) PostToolUse(_ context.Context, _ string, _, _ []byte, _ bool) {
	h.postCalls.Add(1)
}

func (h *fakeMultiHookRunner) Stop(_ context.Context, _ []llm.Message) (bool, []string, string) {
	return false, nil, ""
}

func TestMultiToolCallParallelExecutionAndOrdering(t *testing.T) {
	var active atomic.Int32
	var maxActive atomic.Int32

	sleepTool := readTool("probe_step", "sleep probe", obj(map[string]any{"id": str("id")}), func(_ context.Context, in json.RawMessage) (actool.Result, error) {
		cur := active.Add(1)
		for {
			prev := maxActive.Load()
			if cur <= prev || maxActive.CompareAndSwap(prev, cur) {
				break
			}
		}
		time.Sleep(30 * time.Millisecond)
		active.Add(-1)
		var a struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(in, &a)
		return actool.Text("ok:" + a.ID), nil
	})
	otherTool := readTool("ping_step", "ping", obj(map[string]any{}), func(context.Context, json.RawMessage) (actool.Result, error) {
		return actool.Text("pong"), nil
	})

	tools := withMultiToolCall([]actool.CoreTool{sleepTool, otherTool}, nil)
	mt := tools[len(tools)-1]
	if mt.Name() != "multi_tool_call" {
		t.Fatalf("expected multi_tool_call appended, got %q", mt.Name())
	}

	res, err := mt.Call(context.Background(), json.RawMessage(`{
		"calls": [
			{"tool": "probe_step", "input": {"id": "0"}},
			{"tool": "probe_step", "input": {"id": "1"}},
			{"tool": "probe_step", "input": {"id": "2"}},
			{"tool": "probe_step", "input": {"id": "3"}}
		]
	}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("multi_tool_call failed: err=%v res=%+v", err, res)
	}
	if maxActive.Load() < 2 {
		t.Fatalf("expected concurrent execution (maxActive >= 2), got %d", maxActive.Load())
	}

	var parsed struct {
		Total     int                  `json:"total"`
		Succeeded int                  `json:"succeeded"`
		Failed    int                  `json:"failed"`
		Results   []multiToolSubResult `json:"results"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &parsed); err != nil {
		t.Fatalf("unmarshal result: %v", err)
	}
	if parsed.Total != 4 || parsed.Succeeded != 4 || parsed.Failed != 0 {
		t.Fatalf("unexpected counts: %+v", parsed)
	}
	for i, want := range []string{"ok:0", "ok:1", "ok:2", "ok:3"} {
		if parsed.Results[i].Index != i || parsed.Results[i].Output != want {
			t.Fatalf("result[%d] = %+v, want output %q", i, parsed.Results[i], want)
		}
	}
}

func TestMultiToolCallEnforcesHooksAndBlocksRecursion(t *testing.T) {
	hooks := &fakeMultiHookRunner{blockTool: "Bash"}
	bashTool := dummyTool("Bash")
	readOnlyTool := readTool("Read", "read", obj(map[string]any{}), func(context.Context, json.RawMessage) (actool.Result, error) {
		return actool.Text("read-ok"), nil
	})
	tools := withMultiToolCall([]actool.CoreTool{bashTool, readOnlyTool}, hooks)
	mt := tools[len(tools)-1]

	res, err := mt.Call(context.Background(), json.RawMessage(`{
		"calls": [
			{"tool": "Bash", "input": {}},
			{"tool": "Read", "input": {}},
			{"tool": "multi_tool_call", "input": {}},
			{"tool": "NonExistent", "input": {}}
		]
	}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("partial success should not fail whole batch: err=%v res=%+v", err, res)
	}
	var parsed struct {
		Succeeded int                  `json:"succeeded"`
		Failed    int                  `json:"failed"`
		Results   []multiToolSubResult `json:"results"`
	}
	_ = json.Unmarshal([]byte(res.Flatten()), &parsed)
	if parsed.Succeeded != 1 || parsed.Failed != 3 {
		t.Fatalf("expected 1 succeeded / 3 failed, got %+v", parsed)
	}
	if parsed.Results[0].OK || parsed.Results[0].Error != "blocked by hook: Bash" {
		t.Fatalf("expected Bash blocked by hook, got %+v", parsed.Results[0])
	}
	if !parsed.Results[1].OK || parsed.Results[1].Output != "read-ok" {
		t.Fatalf("expected Read ok, got %+v", parsed.Results[1])
	}
	if parsed.Results[2].OK || parsed.Results[3].OK {
		t.Fatalf("expected recursion and unknown tool to fail: %+v %+v", parsed.Results[2], parsed.Results[3])
	}
	if hooks.postCalls.Load() != 1 {
		t.Fatalf("expected PostToolUse called once (for Read), got %d", hooks.postCalls.Load())
	}
}

func TestMultiToolCallSkipsTinyToolset(t *testing.T) {
	onlyOne := []actool.CoreTool{dummyTool("LS")}
	out := withMultiToolCall(onlyOne, nil)
	if len(out) != 1 {
		t.Fatalf("expected tiny toolset unchanged, got len=%d", len(out))
	}
}

func TestConcurrencySafeARTEXTools(t *testing.T) {
	ts := NewToolSet(nil, "")
	for _, tl := range append(ts.c2Tools(), ts.portScanTool(), ts.dirScanTool(), ts.repeaterSend(), ts.repeaterCapture(), ts.screenshotTool()) {
		if tl.Name() == "c2_exec" {
			continue
		}
		if !tl.IsConcurrencySafe(nil) {
			t.Errorf("expected %s to be concurrency-safe", tl.Name())
		}
	}
	wf := NewWebFetchTool(context.Background(), "", "")
	if !wf.IsConcurrencySafe(nil) {
		t.Error("expected governed WebFetch to be concurrency-safe")
	}
}
