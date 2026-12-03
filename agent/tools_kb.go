package agent

// tools_kb.go — kb_search: knowledge-base retrieval (ported from AI-PENTEST agent/tools/knowledge_search.py).
// The corpus is the four-chapter knowledge summary distilled automatically when a task reaches a
// terminal state (execution overview / vulnerabilities and reusable techniques / lessons learned /
// next-time advice), scored by a mix of bigram cosine and lexical hits. It lets the agent check what
// accumulated on the same target or technique before starting a new task, reusing proven techniques
// and avoiding known dead ends.

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// kbSearcher is the retrieval callback (injected by the server so the agent does not depend on the server package).
var kbSearchHook func(query string, topK int) (results []KBHit, totalChunks int, err error)

type KBHit struct {
	TaskID int64   `json:"task_id"`
	Title  string  `json:"title"`
	Score  float64 `json:"score"`
	Text   string  `json:"text"`
}

// SetKBSearcher injects the retrieval core at server startup.
func SetKBSearcher(fn func(string, int) ([]KBHit, int, error)) {
	kbSearchHook = fn
}

func (t *ToolSet) kbSearchTool() actool.CoreTool {
	return readTool("kb_search",
		"Search the historical task knowledge base (reusing lessons accumulated across tasks). Every task that reaches a terminal state is distilled into a knowledge summary: execution overview / vulnerabilities and reusable techniques (targets, payloads/POCs included) / lessons learned / next-time advice. Use it when: (1) before starting on a new target, search the same target or technique keywords to reuse proven techniques; (2) when stuck, look up lessons from similar situations. Query terms work best as \"target characteristic + technique keyword\", e.g. \"nacos unauthenticated\" or \"SQL injection union\".",
		obj(map[string]any{
			"query": str("query terms; include a target characteristic plus a technique keyword"),
			"top_k": intp("result count 3-10, default 5"),
		}, "query"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Query string `json:"query"`
				TopK  int    `json:"top_k"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("failed to parse arguments: " + err.Error()), nil
			}
			if strings.TrimSpace(a.Query) == "" {
				return actool.Errorf("query is required"), nil
			}
			if kbSearchHook == nil {
				return actool.Errorf("knowledge-base retrieval is unavailable (not wired up)"), nil
			}
			hits, total, err := kbSearchHook(a.Query, a.TopK)
			if err != nil {
				return actool.Errorf("retrieval failed: " + err.Error()), nil
			}
			if len(hits) == 0 {
				return actool.Text(fmt.Sprintf("Nothing relevant in the knowledge base (query: %s; indexed chunks: %d).", a.Query, total)), nil
			}
			var b strings.Builder
			fmt.Fprintf(&b, "%d knowledge-base hits (most relevant first):\n", len(hits))
			for i, h := range hits {
				text := h.Text
				if len(text) > 1500 {
					text = text[:1500] + "…(truncated)"
				}
				fmt.Fprintf(&b, "\n---- [%d] task #%d %s (score %.3f) ----\n%s\n", i+1, h.TaskID, h.Title, h.Score, text)
			}
			return actool.Text(b.String()), nil
		})
}

// ---- Dictionary-centre tools (knowledge-base phase two): accumulate + reuse ----

// dictHooks is the dictionary read/write callback injected by the server (decoupling the agent from the server package).
var dictHooks struct {
	add   func(kind, value, note string) error
	query func(kind, q string, limit int) ([]DictEntry, error)
}

// DictEntry is a dictionary entry (the agent-side view).
type DictEntry struct {
	Kind       string `json:"kind"`
	Value      string `json:"value"`
	Note       string `json:"note"`
	Context    string `json:"context"`
	HitCount   int    `json:"hit_count"`
	LastStatus int    `json:"last_status"`
}

// SetDictHooks injects the hooks at server startup.
func SetDictHooks(add func(kind, value, note string) error, query func(kind, q string, limit int) ([]DictEntry, error)) {
	dictHooks.add = add
	dictHooks.query = query
}

// dictAddTool accumulates into the dictionary during testing: record effective paths, usable credentials and sensitive parameters for reuse across tasks.
func (t *ToolSet) dictAddTool() actool.CoreTool {
	return writeTool("dict_add",
		"Add an entry proven effective during testing to the dictionary centre (reused across tasks). kind: path (web path/directory/API, treated uniformly) / user (username) / pass (password) / param (sensitive parameter name) / subdomain. Use it when: (1) you find an unauthenticated accessible path (e.g. /actuator/env) → path; (2) you obtain usable credentials (weak, default or leaked) → user+pass; (3) you find a sensitive parameter (an exploitable one such as debug/file/url) → param.",
		obj(map[string]any{
			"kind":  str("category: path / user / pass / param / subdomain"),
			"value": str("entry value (for path, omitting the leading slash is preferred; it is normalised automatically)"),
			"note":  str("optional: a one-line note (e.g. nacos default credential, common in 2024)"),
		}, "kind", "value"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Kind  string `json:"kind"`
				Value string `json:"value"`
				Note  string `json:"note"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("failed to parse arguments: " + err.Error()), nil
			}
			if dictHooks.add == nil {
				return actool.Errorf("the dictionary centre is unavailable (not wired up)"), nil
			}
			if err := dictHooks.add(a.Kind, a.Value, a.Note); err != nil {
				return actool.Errorf("failed to store the entry: " + err.Error()), nil
			}
			return actool.Text("✅ Stored in the dictionary centre (" + a.Kind + "): " + a.Value), nil
		})
}

// dictQueryTool queries the dictionary: candidate paths to test, candidate credentials for login attempts.
func (t *ToolSet) dictQueryTool() actool.CoreTool {
	return readTool("dict_query",
		"Query the dictionary centre (cross-task accumulation plus built-in seeds). kind: path (path/directory/API) / user / pass / param / subdomain; q is an optional fuzzy filter. Use it when: (1) after fingerprinting, look up related paths (q=nacos) and verify them one by one; (2) before testing a login endpoint, pull user/pass candidates (pair with repeater_send or build the request yourself); (3) when fuzzing parameter names, take param candidates. Results are ordered by historical hit count, descending.",
		obj(map[string]any{
			"kind":  str("category: path / user / pass / param / subdomain"),
			"q":     str("optional: fuzzy filter (value/note/context)"),
			"limit": intp("result count, default 30, maximum 100"),
		}, "kind"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Kind  string `json:"kind"`
				Q     string `json:"q"`
				Limit int    `json:"limit"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("failed to parse arguments: " + err.Error()), nil
			}
			if dictHooks.query == nil {
				return actool.Errorf("the dictionary centre is unavailable (not wired up)"), nil
			}
			if a.Limit <= 0 || a.Limit > 100 {
				a.Limit = 30
			}
			entries, err := dictHooks.query(a.Kind, a.Q, a.Limit)
			if err != nil {
				return actool.Errorf("query failed: " + err.Error()), nil
			}
			if len(entries) == 0 {
				return actool.Text("No matches in that dictionary category (kind=" + a.Kind + " q=" + a.Q + ")."), nil
			}
			var b strings.Builder
			fmt.Fprintf(&b, "Dictionary %s: %d hits (by historical hit count, descending):\n", a.Kind, len(entries))
			for i, e := range entries {
				v := e.Value
				if a.Kind == "path" {
					v = "/" + strings.TrimLeft(v, "/")
				}
				fmt.Fprintf(&b, "%d. %s", i+1, v)
				if e.HitCount > 1 {
					fmt.Fprintf(&b, " (hit %d times", e.HitCount)
					if e.LastStatus > 0 {
						fmt.Fprintf(&b, ", last %d", e.LastStatus)
					}
					b.WriteString("）")
				}
				if e.Note != "" {
					b.WriteString("  — " + e.Note)
				}
				b.WriteByte('\n')
			}
			return actool.Text(b.String()), nil
		})
}
