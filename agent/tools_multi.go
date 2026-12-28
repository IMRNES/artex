package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	defaultToolMaxConcurrency  = 10
	maxToolMaxConcurrency      = 20
	defaultMultiToolParallel   = 6
	maxMultiToolBatch          = 12
	maxMultiToolSubOutputChars = 12000
)

// toolMaxConcurrency returns the max concurrent native tool calls allowed by
// Norma's streamExec, configurable via ARTEX_MAX_TOOL_CONCURRENCY (1..20, default 10).
func toolMaxConcurrency() int {
	raw := strings.TrimSpace(os.Getenv("ARTEX_MAX_TOOL_CONCURRENCY"))
	if raw == "" {
		return defaultToolMaxConcurrency
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return defaultToolMaxConcurrency
	}
	if n > maxToolMaxConcurrency {
		return maxToolMaxConcurrency
	}
	return n
}

type multiToolCallItem struct {
	Tool  string          `json:"tool"`
	Input json.RawMessage `json:"input,omitempty"`
}

// decodeMultiToolCalls parses the "calls" field, accepting both the array the
// schema declares and the JSON-encoded string the model often sends instead
// ("calls": "[{\"tool\":...}]"). A string that does not decode to an array is
// refused with the expected shape; null and absent mean "no calls".
func stripJSONCodeFence(s string) string {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, "```") {
		return s
	}
	if nl := strings.IndexByte(s, '\n'); nl >= 0 {
		s = s[nl+1:]
	} else {
		return s
	}
	s = strings.TrimSpace(s)
	if strings.HasSuffix(s, "```") {
		s = strings.TrimSpace(strings.TrimSuffix(s, "```"))
	}
	return s
}

func decodeMultiToolCalls(raw json.RawMessage) ([]multiToolCallItem, error) {
	t := bytes.TrimSpace(raw)
	if len(t) == 0 || string(t) == "null" {
		return nil, nil
	}
	switch t[0] {
	case '[':
		var calls []multiToolCallItem
		if err := json.Unmarshal(t, &calls); err != nil {
			if repaired, ok := repairJSONArrayExtraBraces(t); ok {
				if rerr := json.Unmarshal(repaired, &calls); rerr == nil {
					return calls, nil
				}
			}
			return nil, err
		}
		return calls, nil
	case '"':
		var inner string
		if err := json.Unmarshal(t, &inner); err != nil {
			return nil, err
		}
		inner = stripJSONCodeFence(inner)
		if inner == "" {
			return nil, nil
		}
		if !strings.HasPrefix(inner, "[") {
			return nil, fmt.Errorf(`calls was sent as a string that is not a JSON array; send an array of {"tool","input"} objects`)
		}
		rawBytes := []byte(inner)
		var calls []multiToolCallItem
		if err := json.Unmarshal(rawBytes, &calls); err != nil {
			if repaired, ok := repairJSONArrayExtraBraces(rawBytes); ok {
				if rerr := json.Unmarshal(repaired, &calls); rerr == nil {
					return calls, nil
				}
			}
			return nil, fmt.Errorf("calls was sent as a JSON string but does not decode to an array of calls: %w", err)
		}
		return calls, nil
	default:
		return nil, fmt.Errorf(`calls must be an array of {"tool","input"} objects`)
	}
}

type multiToolSubResult struct {
	Index      int    `json:"index"`
	Tool       string `json:"tool"`
	OK         bool   `json:"ok"`
	DurationMS int64  `json:"duration_ms"`
	Output     string `json:"output,omitempty"`
	Error      string `json:"error,omitempty"`
}

// withMultiToolCall appends the multi_tool_call batch fan-out tool when the
// session has at least 2 tools, enforcing hooks (Guard/RoE/Safety/TargetGate)
// on every individual sub-call.
func withMultiToolCall(tools []actool.CoreTool, hooks harness.HookRunner) []actool.CoreTool {
	if len(tools) < 2 {
		return tools
	}
	byName := make(map[string]actool.CoreTool, len(tools))
	for _, t := range tools {
		if t == nil || t.Name() == "multi_tool_call" {
			continue
		}
		byName[t.Name()] = t
	}
	if len(byName) < 2 {
		return tools
	}

	schema := obj(map[string]any{
		"calls": map[string]any{
			"type":        "array",
			"description": fmt.Sprintf("1 to %d independent tool calls to run concurrently.", maxMultiToolBatch),
			"minItems":    1,
			"maxItems":    maxMultiToolBatch,
			"items": obj(map[string]any{
				"tool":  str("Exact tool name from your available tools."),
				"input": map[string]any{"type": "object", "description": "Arguments object for that tool (default {})."},
			}, "tool"),
		},
		"max_parallel": intp(fmt.Sprintf("Optional concurrency limit (1-%d, default %d).", toolMaxConcurrency(), defaultMultiToolParallel)),
	}, "calls")

	mt := actool.Build(actool.Spec{
		Name: "multi_tool_call",
		Description: fmt.Sprintf(
			"Execute 1 to %d independent tool calls concurrently in a single turn and return ordered results. "+
				"Use this to batch independent recon checks, reads, HTTP probes, or file inspections instead of spending one turn per call. "+
				"Every sub-call passes through the same security/RoE/guard hooks as a direct call.",
			maxMultiToolBatch,
		),
		Schema:     schema,
		RawInput:   true,
		ReadOnly:   func(json.RawMessage) bool { return false },
		Concurrent: func(json.RawMessage) bool { return false },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, raw json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			var req struct {
				Calls       json.RawMessage `json:"calls"`
				MaxParallel int             `json:"max_parallel"`
			}
			if err := json.Unmarshal(raw, &req); err != nil {
				return actool.Errorf("invalid multi_tool_call input: " + err.Error()), nil
			}
			// The model frequently serialises the call list as a JSON string
			// ("calls": "[{\"tool\":...}]") instead of an array. Measured on
			// production traffic: 16 of 27 real multi_tool_call calls arrived that
			// way and every one was rejected with "calls: expected array", costing
			// the worker a full round to rediscover the shape. Accept the string
			// form here and decode it, the same coercion record_coverage already
			// applies to its list fields. Any other shape is refused with the
			// expected type so the error still teaches the fix.
			calls, err := decodeMultiToolCalls(req.Calls)
			if err != nil {
				return actool.Errorf("invalid multi_tool_call input: " + err.Error()), nil
			}
			if len(calls) == 0 {
				return actool.Errorf("calls must not be empty"), nil
			}
			if len(calls) > maxMultiToolBatch {
				return actool.Errorf(fmt.Sprintf("at most %d calls allowed per multi_tool_call", maxMultiToolBatch)), nil
			}
			limit := req.MaxParallel
			if limit <= 0 {
				limit = defaultMultiToolParallel
			}
			if maxC := toolMaxConcurrency(); limit > maxC {
				limit = maxC
			}
			if limit > len(calls) {
				limit = len(calls)
			}

			startedAll := time.Now()
			results := make([]multiToolSubResult, len(calls))
			sem := make(chan struct{}, limit)
			var wg sync.WaitGroup

			for i, item := range calls {
				wg.Add(1)
				go func(idx int, c multiToolCallItem) {
					defer wg.Done()
					sem <- struct{}{}
					defer func() { <-sem }()

					start := time.Now()
					name := strings.TrimSpace(c.Tool)
					if name == "" || name == "multi_tool_call" {
						results[idx] = multiToolSubResult{
							Index: idx, Tool: name, OK: false, DurationMS: time.Since(start).Milliseconds(),
							Error: "invalid or recursive tool name",
						}
						return
					}
					targetTool, ok := byName[name]
					if !ok {
						results[idx] = multiToolSubResult{
							Index: idx, Tool: name, OK: false, DurationMS: time.Since(start).Milliseconds(),
							Error: fmt.Sprintf("tool %q is not available in this session", name),
						}
						return
					}

					subIn := c.Input
					if len(subIn) == 0 || string(subIn) == "null" {
						subIn = json.RawMessage(`{}`)
					}
					if hooks != nil {
						if block, msg, updated := hooks.PreToolUse(ctx, name, subIn); block {
							results[idx] = multiToolSubResult{
								Index: idx, Tool: name, OK: false, DurationMS: time.Since(start).Milliseconds(),
								Error: msg,
							}
							return
						} else if len(updated) > 0 {
							subIn = updated
						}
					}

					res, err := targetTool.Call(ctx, subIn, tc)
					dur := time.Since(start).Milliseconds()
					if err != nil {
						if hooks != nil {
							hooks.PostToolUse(ctx, name, subIn, []byte(err.Error()), true)
						}
						results[idx] = multiToolSubResult{
							Index: idx, Tool: name, OK: false, DurationMS: dur, Error: err.Error(),
						}
						return
					}

					out := res.Flatten()
					if len(out) > maxMultiToolSubOutputChars {
						out = out[:maxMultiToolSubOutputChars] + "\n…(truncated)"
					}
					if hooks != nil {
						hooks.PostToolUse(ctx, name, subIn, []byte(out), res.IsError)
					}
					if res.IsError {
						results[idx] = multiToolSubResult{
							Index: idx, Tool: name, OK: false, DurationMS: dur, Error: out,
						}
						return
					}
					results[idx] = multiToolSubResult{
						Index: idx, Tool: name, OK: true, DurationMS: dur, Output: out,
					}
				}(i, item)
			}
			wg.Wait()

			succeeded, failed := 0, 0
			for _, r := range results {
				if r.OK {
					succeeded++
				} else {
					failed++
				}
			}
			payload, _ := json.Marshal(map[string]any{
				"total":      len(results),
				"succeeded":  succeeded,
				"failed":     failed,
				"elapsed_ms": time.Since(startedAll).Milliseconds(),
				"results":    results,
			})
			res := actool.Text(string(payload))
			if succeeded == 0 && failed > 0 {
				res.IsError = true
			}
			return res, nil
		},
	})

	out := make([]actool.CoreTool, len(tools)+1)
	copy(out, tools)
	out[len(tools)] = mt
	return out
}
