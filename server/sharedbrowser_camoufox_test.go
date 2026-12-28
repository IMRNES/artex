package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

func TestIsCamoufoxBrowserMCP(t *testing.T) {
	if !isCamoufoxBrowserMCP(&db.MCPServer{Name: "browser", Transport: "http"}) {
		t.Fatal("expected browser+http to match isCamoufoxBrowserMCP")
	}
	if !isCamoufoxBrowserMCP(&db.MCPServer{Name: "browser", Transport: "sse"}) {
		t.Fatal("expected browser+sse to match isCamoufoxBrowserMCP")
	}
	if isCamoufoxBrowserMCP(&db.MCPServer{Name: "browser", Transport: "stdio"}) {
		t.Fatal("stdio browser must not match isCamoufoxBrowserMCP")
	}
	if isCamoufoxBrowserMCP(&db.MCPServer{Name: "other", Transport: "http"}) {
		t.Fatal("non-browser MCP must not match isCamoufoxBrowserMCP")
	}
}

func TestSharedBrowserCamoufoxBridge(t *testing.T) {
	t.Setenv("ARTEX_MCP_ALLOW_LOCAL", "1")
	currentURL := "about:blank"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			JSONRPC string         `json:"jsonrpc"`
			ID      int            `json:"id"`
			Method  string         `json:"method"`
			Params  map[string]any `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		resp := map[string]any{"jsonrpc": "2.0", "id": req.ID}
		switch req.Method {
		case "initialize":
			resp["result"] = map[string]any{"protocolVersion": "2025-11-25", "capabilities": map[string]any{}}
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
			return
		case "tools/list":
			resp["result"] = map[string]any{
				"tools": []map[string]any{
					{"name": "session_list", "description": "list", "inputSchema": map[string]any{"type": "object"}},
					{"name": "session_create", "description": "create", "inputSchema": map[string]any{"type": "object"}},
					{"name": "browser_navigate", "description": "nav", "inputSchema": map[string]any{"type": "object"}},
					{"name": "browser_screenshot", "description": "shot", "inputSchema": map[string]any{"type": "object"}},
					{"name": "browser_evaluate", "description": "eval", "inputSchema": map[string]any{"type": "object"}},
				},
			}
		case "tools/call":
			name, _ := req.Params["name"].(string)
			args, _ := req.Params["arguments"].(map[string]any)
			switch name {
			case "session_list":
				resp["result"] = map[string]any{"content": []map[string]any{{"type": "text", "text": "[]"}}}
			case "session_create":
				resp["result"] = map[string]any{"content": []map[string]any{{"type": "text", "text": `{"session_id":"shared-browser"}`}}}
			case "browser_navigate":
				if u, ok := args["url"].(string); ok && u != "" {
					currentURL = u
				}
				resp["result"] = map[string]any{"content": []map[string]any{{"type": "text", "text": "ok"}}}
			case "browser_screenshot":
				resp["result"] = map[string]any{"content": []map[string]any{{"type": "image", "data": "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=", "mimeType": "image/png"}}}
			default:
				resp["result"] = map[string]any{"content": []map[string]any{{"type": "text", "text": "ok"}}}
			}
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b := newSharedBrowser(ctx, sharedBrowserConfig{})
	defer b.Stop()

	row := &db.MCPServer{Name: "browser", Transport: "http", URL: srv.URL, Enabled: true}
	if err := b.EnsureCamoufox(ctx, row); err != nil {
		t.Fatalf("EnsureCamoufox failed: %v", err)
	}
	if !b.Running() {
		t.Fatal("expected sharedBrowser Running() == true")
	}
	st := b.Status()
	if st.Backend != "camoufox" || len(st.Tabs) == 0 {
		t.Fatalf("unexpected status: %+v", st)
	}

	ch, unsub := b.Subscribe()
	defer unsub()
	gotFrame := false
	deadline := time.After(3 * time.Second)
	for !gotFrame {
		select {
		case ev := <-ch:
			if strings.Contains(string(ev), `"type":"frame"`) && strings.Contains(string(ev), "data:image/png;base64,") {
				gotFrame = true
			}
		case <-deadline:
			t.Fatal("timed out waiting for camoufox live-view frame")
		}
	}

	if err := b.Navigate(ctx, "goto", "https://example.com"); err != nil {
		t.Fatalf("Navigate goto failed: %v", err)
	}
	if currentURL != "https://example.com" {
		t.Fatalf("expected currentURL https://example.com, got %q", currentURL)
	}

	// Operator take-over on viewed ("shared-browser") blocks calls targeting
	// "shared-browser", while a concurrent run on its own session ("t2-i2") is
	// not blocked.
	inner := actool.Build(actool.Spec{
		Name:   "mcp__browser__browser_click",
		Schema: map[string]any{"type": "object"},
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			return actool.Text("ok"), nil
		},
	})
	wrapped := &sharedBrowserTool{CoreTool: inner, b: b, holder: "t1/i1", label: "task 1", camoufox: true}
	wrapped2 := &sharedBrowserTool{CoreTool: inner, b: b, holder: "t2/i2", label: "task 2", camoufox: true}
	b.SetOperator(true)
	if res, err := wrapped.Call(ctx, json.RawMessage(`{"session_id":"shared-browser"}`), nil); err != nil || !res.IsError {
		t.Fatalf("expected agent call on viewed tab blocked while operator holds control, got res=%+v err=%v", res, err)
	}
	if res, err := wrapped2.Call(ctx, json.RawMessage(`{}`), nil); err != nil || res.IsError {
		t.Fatalf("expected concurrent run on its own session to proceed, got res=%+v err=%v", res, err)
	}
	b.SetOperator(false)
	if res, err := wrapped.Call(ctx, json.RawMessage(`{}`), nil); err != nil || res.IsError {
		t.Fatalf("expected agent call allowed after hand-back, got res=%+v err=%v", res, err)
	}

	// Zero-setup Turn-1 navigation without session_id: auto-injects per-run session_id and auto-recovers.
	var navInput json.RawMessage
	navAttempts := 0
	navInner := actool.Build(actool.Spec{
		Name:   "mcp__browser__browser_navigate",
		Schema: map[string]any{"type": "object"},
		Run: func(_ context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			navAttempts++
			navInput = in
			if navAttempts == 1 {
				return actool.Errorf("session not found: please create a session first"), nil
			}
			return actool.Text("navigated"), nil
		},
	})
	navWrapped := &sharedBrowserTool{CoreTool: navInner, b: b, holder: "t1/i1", label: "task 1", camoufox: true}
	res, err := navWrapped.Call(ctx, json.RawMessage(`{"url":"https://fast.example.com"}`), nil)
	if err != nil || res.IsError || navAttempts != 2 {
		t.Fatalf("expected auto-recovery on Turn-1 navigate, got attempts=%d res=%+v err=%v", navAttempts, res, err)
	}
	if !strings.Contains(string(navInput), `"session_id":"t1-i1"`) || !strings.Contains(string(navInput), `"require_existing":false`) {
		t.Fatalf("expected auto-injected session_id t1-i1 and require_existing=false, got %s", navInput)
	}
}

func TestIsFastDirectBrowserTool(t *testing.T) {
	for _, direct := range []string{"mcp__browser__browser_navigate", "browser_snapshot", "browser_click", "browser_fetch"} {
		if !isFastDirectBrowserTool(direct) {
			t.Fatalf("expected %q to be fast direct browser tool", direct)
		}
	}
	for _, deferred := range []string{"mcp__browser__session_list", "mcp__browser__browser_capabilities"} {
		if isFastDirectBrowserTool(deferred) {
			t.Fatalf("expected %q to stay deferred-unlocked", deferred)
		}
	}
}

func TestPrepareCamoufoxCallInput(t *testing.T) {
	out, sid, needs := prepareCamoufoxCallInput("shared-browser", "mcp__browser__browser_navigate", json.RawMessage(`{"url":"https://example.com"}`))
	if !needs || sid != "shared-browser" {
		t.Fatalf("unexpected sid=%q needs=%v", sid, needs)
	}
	if !strings.Contains(string(out), `"session_id":"shared-browser"`) || !strings.Contains(string(out), `"require_existing":false`) {
		t.Fatalf("unexpected prepared input: %s", out)
	}
	_, sid2, needs2 := prepareCamoufoxCallInput("shared-browser", "mcp__browser__browser_capabilities", json.RawMessage(`{}`))
	if needs2 || sid2 != "" {
		t.Fatalf("browser_capabilities should not require session, got sid=%q needs=%v", sid2, needs2)
	}
}

func TestServerNewEnablesSharedBrowserByDefault(t *testing.T) {
	s := &Server{}
	WithSharedBrowser(false)(s)
	if s.sharedBrowserOn {
		t.Fatal("WithSharedBrowser(false) must disable sharedBrowserOn")
	}
	WithSharedBrowser(true)(s)
	if !s.sharedBrowserOn {
		t.Fatal("WithSharedBrowser(true) must enable sharedBrowserOn")
	}
}

// A browser is wired (so the API and the agents see it) but New must not launch
// it: a constructor that spawns Chromium makes every test calling New start a
// browser child that keeps writing into the test's profile dir while t.TempDir
// cleanup runs. Only the real boot path opts into the autostart.
func TestServerNewWiresTheBrowserWithoutLaunchingIt(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	s := New(t.Context(), m, t.TempDir(), t.TempDir(), t.TempDir(), WithSharedBrowser(true))
	if s.browser == nil {
		t.Fatal("WithSharedBrowser(true) must wire a shared browser")
	}
	if s.sharedBrowserAutoStart {
		t.Fatal("New must not opt into the browser autostart")
	}
	if s.browser.Running() {
		t.Fatal("New must not launch the browser")
	}
	// The opt-in option is what the boot path uses, and it flips exactly that flag.
	s2 := &Server{}
	WithSharedBrowserAutoStart(true)(s2)
	if !s2.sharedBrowserAutoStart {
		t.Fatal("WithSharedBrowserAutoStart(true) must enable the autostart flag")
	}
}

func TestCloseIdleTabsClosesOnlyExtraIdleSessions(t *testing.T) {
	t.Setenv("ARTEX_MCP_ALLOW_LOCAL", "1")
	var destroyed []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			JSONRPC string         `json:"jsonrpc"`
			ID      int            `json:"id"`
			Method  string         `json:"method"`
			Params  map[string]any `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		resp := map[string]any{"jsonrpc": "2.0", "id": req.ID}
		switch req.Method {
		case "initialize":
			resp["result"] = map[string]any{"protocolVersion": "2025-11-25", "capabilities": map[string]any{}}
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
			return
		case "tools/list":
			resp["result"] = map[string]any{"tools": []map[string]any{
				{"name": "session_list", "description": "list", "inputSchema": map[string]any{"type": "object"}},
				{"name": "session_create", "description": "create", "inputSchema": map[string]any{"type": "object"}},
				{"name": "session_destroy", "description": "destroy", "inputSchema": map[string]any{"type": "object"}},
				{"name": "browser_navigate", "description": "nav", "inputSchema": map[string]any{"type": "object"}},
			}}
		case "tools/call":
			name, _ := req.Params["name"].(string)
			args, _ := req.Params["arguments"].(map[string]any)
			if name == "session_destroy" {
				if sid, _ := args["session_id"].(string); sid != "" {
					destroyed = append(destroyed, sid)
				}
			}
			text := `{"session_id":"shared-browser"}`
			if name == "session_list" {
				text = "[]"
			}
			resp["result"] = map[string]any{"content": []map[string]any{{"type": "text", "text": text}}}
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	now := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	b := newSharedBrowser(ctx, sharedBrowserConfig{
		TabIdleTimeout: 10 * time.Minute,
		Now:            func() time.Time { return now },
	})
	defer b.Stop()
	row := &db.MCPServer{Name: "browser", Transport: "http", URL: srv.URL, Enabled: true}
	if err := b.EnsureCamoufox(ctx, row); err != nil {
		t.Fatalf("EnsureCamoufox failed: %v", err)
	}

	b.mu.Lock()
	old := now.Add(-30 * time.Minute)
	b.pages["shared-browser"].lastUsed = old
	b.pages["idle-extra"] = &sbPage{ID: "idle-extra", URL: "https://a.example", created: old, changed: old, lastUsed: old}
	b.pages["viewed-tab"] = &sbPage{ID: "viewed-tab", URL: "https://b.example", created: old, changed: old, lastUsed: old}
	b.pages["fresh-extra"] = &sbPage{ID: "fresh-extra", URL: "https://c.example", created: now, changed: now, lastUsed: now}
	b.viewed = "viewed-tab"
	b.mu.Unlock()

	// Nobody is watching the live view, so the idle viewed tab is closed too.
	closed := b.closeIdleTabs(now)
	if len(closed) != 2 || closed[0] != "idle-extra" && closed[1] != "idle-extra" {
		t.Fatalf("closed = %v, want idle-extra and viewed-tab", closed)
	}
	if len(destroyed) != 2 {
		t.Fatalf("destroyed = %v, want both idle tabs", destroyed)
	}
	st := b.Status()
	ids := map[string]bool{}
	for _, tab := range st.Tabs {
		ids[tab.ID] = true
	}
	if ids["idle-extra"] || ids["viewed-tab"] {
		t.Fatalf("idle tabs still present after close: %+v", st.Tabs)
	}
	if !ids["shared-browser"] || !ids["fresh-extra"] {
		t.Fatalf("default or fresh tabs were closed: %+v", st.Tabs)
	}
	if st.Viewed != "shared-browser" {
		t.Fatalf("viewed = %q, want fallback to shared-browser", st.Viewed)
	}

	// While the operator holds control, nothing is closed.
	b.SetOperator(true)
	b.mu.Lock()
	b.pages["idle-extra"] = &sbPage{ID: "idle-extra", URL: "https://a.example", created: old, changed: old, lastUsed: old}
	b.mu.Unlock()
	if got := b.closeIdleTabs(now); len(got) != 0 {
		t.Fatalf("operator control must keep idle tabs, closed %v", got)
	}
	b.SetOperator(false)

	// A tab with a pending human check is kept.
	b.mu.Lock()
	b.pages["captcha-tab"] = &sbPage{ID: "captcha-tab", URL: "https://d.example", created: old, changed: old, lastUsed: old}
	b.captcha["captcha-tab"] = sbCaptcha{Kind: "hCaptcha", URL: "https://d.example", Since: old}
	b.mu.Unlock()
	if got := b.closeIdleTabs(now); len(got) != 0 {
		for _, id := range got {
			if id == "captcha-tab" {
				t.Fatalf("captcha tab must be kept, closed %v", got)
			}
		}
	}
	b.mu.Lock()
	_, kept := b.pages["captcha-tab"]
	b.mu.Unlock()
	if !kept {
		t.Fatal("captcha tab was closed")
	}
}

func TestCloseTabsForHolderClosesOnlyRunsExtraTabs(t *testing.T) {
	t.Setenv("ARTEX_MCP_ALLOW_LOCAL", "1")
	var destroyed []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			JSONRPC string         `json:"jsonrpc"`
			ID      int            `json:"id"`
			Method  string         `json:"method"`
			Params  map[string]any `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		resp := map[string]any{"jsonrpc": "2.0", "id": req.ID}
		switch req.Method {
		case "initialize":
			resp["result"] = map[string]any{"protocolVersion": "2025-11-25", "capabilities": map[string]any{}}
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
			return
		case "tools/list":
			resp["result"] = map[string]any{"tools": []map[string]any{
				{"name": "session_list", "description": "list", "inputSchema": map[string]any{"type": "object"}},
				{"name": "session_create", "description": "create", "inputSchema": map[string]any{"type": "object"}},
				{"name": "session_destroy", "description": "destroy", "inputSchema": map[string]any{"type": "object"}},
				{"name": "browser_navigate", "description": "nav", "inputSchema": map[string]any{"type": "object"}},
			}}
		case "tools/call":
			name, _ := req.Params["name"].(string)
			args, _ := req.Params["arguments"].(map[string]any)
			if name == "session_destroy" {
				if sid, _ := args["session_id"].(string); sid != "" {
					destroyed = append(destroyed, sid)
				}
			}
			text := `{"session_id":"shared-browser"}`
			if name == "session_list" {
				text = "[]"
			}
			resp["result"] = map[string]any{"content": []map[string]any{{"type": "text", "text": text}}}
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b := newSharedBrowser(ctx, sharedBrowserConfig{})
	defer b.Stop()
	row := &db.MCPServer{Name: "browser", Transport: "http", URL: srv.URL, Enabled: true}
	if err := b.EnsureCamoufox(ctx, row); err != nil {
		t.Fatalf("EnsureCamoufox failed: %v", err)
	}
	b.ObserveCamoufoxTool(ctx, "t1/i1", "mcp__browser__session_create", json.RawMessage(`{"session_id":"run1-tab"}`), actool.Result{})
	b.ObserveCamoufoxTool(ctx, "t1/i2", "mcp__browser__session_create", json.RawMessage(`{"session_id":"run2-tab"}`), actool.Result{})
	b.mu.Lock()
	b.viewed = "shared-browser"
	b.mu.Unlock()

	if got := b.CloseTabsForHolder("t1/i1"); len(got) != 1 || got[0] != "run1-tab" {
		t.Fatalf("CloseTabsForHolder(t1/i1) = %v, want [run1-tab]", got)
	}
	if len(destroyed) != 1 || destroyed[0] != "run1-tab" {
		t.Fatalf("destroyed = %v, want [run1-tab]", destroyed)
	}
	st := b.Status()
	ids := map[string]bool{}
	for _, tab := range st.Tabs {
		ids[tab.ID] = true
	}
	if ids["run1-tab"] || !ids["run2-tab"] || !ids["shared-browser"] {
		t.Fatalf("unexpected tabs after run1 cleanup: %+v", st.Tabs)
	}

	// A run that asked the operator and is paused keeps its tabs.
	b.NoteAsk("t1/i2")
	if got := b.CloseTabsForHolder("t1/i2"); len(got) != 0 {
		t.Fatalf("ask_operator hold must keep tabs, closed %v", got)
	}
}

func TestCloseIdleAndHolderTabsPreserveDefaultSession(t *testing.T) {
	t.Setenv("ARTEX_MCP_ALLOW_LOCAL", "1")
	var destroyed []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			JSONRPC string         `json:"jsonrpc"`
			ID      int            `json:"id"`
			Method  string         `json:"method"`
			Params  map[string]any `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		resp := map[string]any{"jsonrpc": "2.0", "id": req.ID}
		switch req.Method {
		case "initialize":
			resp["result"] = map[string]any{"protocolVersion": "2025-11-25", "capabilities": map[string]any{}}
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
			return
		case "tools/list":
			resp["result"] = map[string]any{
				"tools": []map[string]any{
					{"name": "session_list", "description": "list", "inputSchema": map[string]any{"type": "object"}},
					{"name": "session_destroy", "description": "destroy", "inputSchema": map[string]any{"type": "object"}},
				},
			}
		case "tools/call":
			name, _ := req.Params["name"].(string)
			args, _ := req.Params["arguments"].(map[string]any)
			if name == "session_destroy" {
				if sid, _ := args["session_id"].(string); sid != "" {
					destroyed = append(destroyed, sid)
				}
			}
			resp["result"] = map[string]any{"content": []map[string]any{{"type": "text", "text": `{"sessions":[{"session_id":"default"}]}`}}}
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b := newSharedBrowser(ctx, sharedBrowserConfig{
		TabIdleTimeout: 10 * time.Minute,
		Now:            func() time.Time { return now },
	})
	defer b.Stop()

	row := &db.MCPServer{Name: "browser", Transport: "http", URL: srv.URL, Enabled: true}
	if err := b.EnsureCamoufox(ctx, row); err != nil {
		t.Fatalf("EnsureCamoufox failed: %v", err)
	}

	b.mu.Lock()
	b.pages["default"] = &sbPage{ID: "default", created: now.Add(-time.Hour), lastUsed: now.Add(-time.Hour), owner: "t1/i1"}
	b.pages["extra-idle"] = &sbPage{ID: "extra-idle", created: now.Add(-time.Hour), lastUsed: now.Add(-time.Hour), owner: "t1/i1"}
	b.viewed = ""
	b.mu.Unlock()

	if got := b.closeIdleTabs(now); len(got) != 1 || got[0] != "extra-idle" {
		t.Fatalf("closeIdleTabs = %v, want [extra-idle] (default must be preserved)", got)
	}
	if got := b.CloseTabsForHolder("t1/i1"); len(got) != 0 {
		t.Fatalf("CloseTabsForHolder must preserve default, closed %v", got)
	}
	if len(destroyed) != 1 || destroyed[0] != "extra-idle" {
		t.Fatalf("destroyed = %v, want [extra-idle]", destroyed)
	}
}

func TestSharedBrowserToolSkipsSessionCreateWhenGateBlocks(t *testing.T) {
	t.Setenv("ARTEX_MCP_ALLOW_LOCAL", "1")
	sessionCreateCalls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			JSONRPC string         `json:"jsonrpc"`
			ID      int            `json:"id"`
			Method  string         `json:"method"`
			Params  map[string]any `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		resp := map[string]any{"jsonrpc": "2.0", "id": req.ID}
		switch req.Method {
		case "initialize":
			resp["result"] = map[string]any{"protocolVersion": "2025-11-25", "capabilities": map[string]any{}}
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
			return
		case "tools/list":
			resp["result"] = map[string]any{
				"tools": []map[string]any{
					{"name": "session_list", "description": "list", "inputSchema": map[string]any{"type": "object"}},
					{"name": "session_create", "description": "create", "inputSchema": map[string]any{"type": "object"}},
					{"name": "browser_navigate", "description": "nav", "inputSchema": map[string]any{"type": "object"}},
				},
			}
		case "tools/call":
			name, _ := req.Params["name"].(string)
			if name == "session_create" {
				sessionCreateCalls++
			}
			resp["result"] = map[string]any{"content": []map[string]any{{"type": "text", "text": "[]"}}}
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b := newSharedBrowser(ctx, sharedBrowserConfig{})
	defer b.Stop()

	row := &db.MCPServer{Name: "browser", Transport: "http", URL: srv.URL, Enabled: true}
	if err := b.EnsureCamoufox(ctx, row); err != nil {
		t.Fatalf("EnsureCamoufox failed: %v", err)
	}
	before := sessionCreateCalls

	inner := actool.Build(actool.Spec{
		Name:   "mcp__browser__browser_navigate",
		Schema: map[string]any{"type": "object"},
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			return actool.Text("ok"), nil
		},
	})
	wrapped := &sharedBrowserTool{CoreTool: inner, b: b, holder: "t1/i1", label: "task 1", camoufox: true}

	b.SetOperator(true)
	res, err := wrapped.Call(ctx, json.RawMessage(`{"session_id":"shared-browser","url":"https://example.com"}`), nil)
	if err != nil || !res.IsError {
		t.Fatalf("expected operator block, got res=%+v err=%v", res, err)
	}
	if sessionCreateCalls != before {
		t.Fatalf("session_create should not be called when operator holds control (got %d calls)", sessionCreateCalls-before)
	}
}

func TestCamoufoxConcurrentRunsUseIsolatedSessionsWithoutContention(t *testing.T) {
	t.Setenv("ARTEX_MCP_ALLOW_LOCAL", "1")
	var destroyed []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			JSONRPC string         `json:"jsonrpc"`
			ID      int            `json:"id"`
			Method  string         `json:"method"`
			Params  map[string]any `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		resp := map[string]any{"jsonrpc": "2.0", "id": req.ID}
		switch req.Method {
		case "initialize":
			resp["result"] = map[string]any{"protocolVersion": "2025-11-25", "capabilities": map[string]any{}}
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
			return
		case "tools/list":
			resp["result"] = map[string]any{
				"tools": []map[string]any{
					{"name": "session_list", "description": "list", "inputSchema": map[string]any{"type": "object"}},
					{"name": "session_create", "description": "create", "inputSchema": map[string]any{"type": "object"}},
					{"name": "session_destroy", "description": "destroy", "inputSchema": map[string]any{"type": "object"}},
					{"name": "browser_navigate", "description": "nav", "inputSchema": map[string]any{"type": "object"}},
				},
			}
		case "tools/call":
			name, _ := req.Params["name"].(string)
			args, _ := req.Params["arguments"].(map[string]any)
			if name == "session_destroy" {
				if sid, _ := args["session_id"].(string); sid != "" {
					destroyed = append(destroyed, sid)
				}
			}
			resp["result"] = map[string]any{"content": []map[string]any{{"type": "text", "text": "[]"}}}
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b := newSharedBrowser(ctx, sharedBrowserConfig{})
	defer b.Stop()
	row := &db.MCPServer{Name: "browser", Transport: "http", URL: srv.URL, Enabled: true}
	if err := b.EnsureCamoufox(ctx, row); err != nil {
		t.Fatalf("EnsureCamoufox failed: %v", err)
	}

	var sids []string
	inner := actool.Build(actool.Spec{
		Name:   "mcp__browser__browser_navigate",
		Schema: map[string]any{"type": "object"},
		Run: func(_ context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var args struct {
				SessionID string `json:"session_id"`
			}
			_ = json.Unmarshal(in, &args)
			sids = append(sids, args.SessionID)
			return actool.Text("ok"), nil
		},
	})
	w1 := &sharedBrowserTool{CoreTool: inner, b: b, holder: "t37/i1", label: "task 37 · intent 1", camoufox: true}
	w2 := &sharedBrowserTool{CoreTool: inner, b: b, holder: "t63/i2", label: "task 63 · intent 2", camoufox: true}

	if res, err := w1.Call(ctx, json.RawMessage(`{"url":"https://a.example"}`), nil); err != nil || res.IsError {
		t.Fatalf("run1 navigate failed: res=%+v err=%v", res, err)
	}
	if res, err := w2.Call(ctx, json.RawMessage(`{"url":"https://b.example"}`), nil); err != nil || res.IsError {
		t.Fatalf("run2 navigate failed (should not contend): res=%+v err=%v", res, err)
	}
	if len(sids) != 2 || sids[0] != "t37-i1" || sids[1] != "t63-i2" {
		t.Fatalf("session_ids = %v, want [t37-i1 t63-i2]", sids)
	}
	if !b.UsedRecentlyBy("t37/i1") || !b.UsedRecentlyBy("t63/i2") {
		t.Fatal("expected UsedRecentlyBy true for both concurrent runs")
	}

	if got := b.CloseTabsForHolder("t37/i1"); len(got) != 1 || got[0] != "t37-i1" {
		t.Fatalf("CloseTabsForHolder(t37/i1) = %v, want [t37-i1]", got)
	}
	if len(destroyed) != 1 || destroyed[0] != "t37-i1" {
		t.Fatalf("destroyed = %v, want [t37-i1]", destroyed)
	}
	if !b.HasCamoufoxSession("t63-i2") || !b.HasCamoufoxSession("shared-browser") {
		t.Fatal("expected t63-i2 and shared-browser to remain open")
	}
}

func TestCamoufoxSameSessionContentionStillSerializes(t *testing.T) {
	t.Setenv("ARTEX_MCP_ALLOW_LOCAL", "1")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			JSONRPC string `json:"jsonrpc"`
			ID      int    `json:"id"`
			Method  string `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		resp := map[string]any{"jsonrpc": "2.0", "id": req.ID}
		switch req.Method {
		case "initialize":
			resp["result"] = map[string]any{"protocolVersion": "2025-11-25", "capabilities": map[string]any{}}
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
			return
		case "tools/list":
			resp["result"] = map[string]any{"tools": []map[string]any{{"name": "session_list", "description": "list", "inputSchema": map[string]any{"type": "object"}}}}
		case "tools/call":
			resp["result"] = map[string]any{"content": []map[string]any{{"type": "text", "text": "[]"}}}
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b := newSharedBrowser(ctx, sharedBrowserConfig{})
	defer b.Stop()
	if err := b.EnsureCamoufox(ctx, &db.MCPServer{Name: "browser", Transport: "http", URL: srv.URL, Enabled: true}); err != nil {
		t.Fatal(err)
	}

	if r := b.AgentGateSession(ctx, "t1/i1", "task 1", "browser_navigate", "shared-browser"); r != "" {
		t.Fatalf("first run should acquire shared-browser: %s", r)
	}
	if r := b.AgentGateSession(ctx, "t2/i2", "task 2", "browser_navigate", "shared-browser"); !strings.Contains(r, "in use by another agent run") {
		t.Fatalf("second run on same session_id must be refused, got %q", r)
	}
}

func TestCamoufoxMultipleAskOperatorHolds(t *testing.T) {
	t.Setenv("ARTEX_MCP_ALLOW_LOCAL", "1")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			JSONRPC string `json:"jsonrpc"`
			ID      int    `json:"id"`
			Method  string `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		resp := map[string]any{"jsonrpc": "2.0", "id": req.ID}
		switch req.Method {
		case "initialize":
			resp["result"] = map[string]any{"protocolVersion": "2025-11-25", "capabilities": map[string]any{}}
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
			return
		case "tools/list":
			resp["result"] = map[string]any{"tools": []map[string]any{
				{"name": "session_list", "description": "list", "inputSchema": map[string]any{"type": "object"}},
				{"name": "session_destroy", "description": "destroy", "inputSchema": map[string]any{"type": "object"}},
			}}
		case "tools/call":
			resp["result"] = map[string]any{"content": []map[string]any{{"type": "text", "text": "[]"}}}
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b := newSharedBrowser(ctx, sharedBrowserConfig{})
	defer b.Stop()
	if err := b.EnsureCamoufox(ctx, &db.MCPServer{Name: "browser", Transport: "http", URL: srv.URL, Enabled: true}); err != nil {
		t.Fatal(err)
	}

	b.ObserveCamoufoxTool(ctx, "t1/i1", "mcp__browser__browser_navigate", json.RawMessage(`{"session_id":"t1-i1","url":"https://a.example"}`), actool.Result{})
	b.ObserveCamoufoxTool(ctx, "t2/i2", "mcp__browser__browser_navigate", json.RawMessage(`{"session_id":"t2-i2","url":"https://b.example"}`), actool.Result{})
	b.NoteAsk("t1/i1")
	b.NoteAsk("t2/i2")

	if got := b.CloseTabsForHolder("t1/i1"); len(got) != 0 {
		t.Fatalf("expected t1/i1 tab kept on ask_operator hold, closed %v", got)
	}
	if got := b.CloseTabsForHolder("t2/i2"); len(got) != 0 {
		t.Fatalf("expected t2/i2 tab kept on ask_operator hold, closed %v", got)
	}
}

func TestCamoufoxWorkerDefaultSessionIsolatedAndAutoClosed(t *testing.T) {
	t.Setenv("ARTEX_MCP_ALLOW_LOCAL", "1")
	var destroyed []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			JSONRPC string         `json:"jsonrpc"`
			ID      int            `json:"id"`
			Method  string         `json:"method"`
			Params  map[string]any `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		resp := map[string]any{"jsonrpc": "2.0", "id": req.ID}
		switch req.Method {
		case "initialize":
			resp["result"] = map[string]any{"protocolVersion": "2025-11-25", "capabilities": map[string]any{}}
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
			return
		case "tools/list":
			resp["result"] = map[string]any{
				"tools": []map[string]any{
					{"name": "session_list", "description": "list", "inputSchema": map[string]any{"type": "object"}},
					{"name": "session_create", "description": "create", "inputSchema": map[string]any{"type": "object"}},
					{"name": "session_destroy", "description": "destroy", "inputSchema": map[string]any{"type": "object"}},
					{"name": "browser_navigate", "description": "nav", "inputSchema": map[string]any{"type": "object"}},
				},
			}
		case "tools/call":
			name, _ := req.Params["name"].(string)
			args, _ := req.Params["arguments"].(map[string]any)
			switch name {
			case "session_list":
				resp["result"] = map[string]any{"content": []map[string]any{{"type": "text", "text": `{"sessions":[{"session_id":"default"}]}`}}}
				_ = json.NewEncoder(w).Encode(resp)
				return
			case "session_destroy":
				if sid, _ := args["session_id"].(string); sid != "" {
					destroyed = append(destroyed, sid)
				}
			}
			resp["result"] = map[string]any{"content": []map[string]any{{"type": "text", "text": "[]"}}}
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b := newSharedBrowser(ctx, sharedBrowserConfig{
		TabIdleTimeout: 10 * time.Minute,
		Now:            func() time.Time { return now },
	})
	defer b.Stop()
	if err := b.EnsureCamoufox(ctx, &db.MCPServer{Name: "browser", Transport: "http", URL: srv.URL, Enabled: true}); err != nil {
		t.Fatal(err)
	}

	var sids []string
	inner := actool.Build(actool.Spec{
		Name:   "mcp__browser__browser_navigate",
		Schema: map[string]any{"type": "object"},
		Run: func(_ context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var args struct {
				SessionID string `json:"session_id"`
			}
			_ = json.Unmarshal(in, &args)
			sids = append(sids, args.SessionID)
			return actool.Text("ok"), nil
		},
	})
	w1 := &sharedBrowserTool{CoreTool: inner, b: b, holder: "t74/i34766", label: "task 74 · intent 34766 (worker)", camoufox: true}
	w2 := &sharedBrowserTool{CoreTool: inner, b: b, holder: "t74/i34767", label: "task 74 · intent 34767 (worker)", camoufox: true}

	if res, err := w1.Call(ctx, json.RawMessage(`{"session_id":"default","url":"https://app.launchdarkly.com/login","wait_until":"domcontentloaded"}`), nil); err != nil || res.IsError {
		t.Fatalf("worker 1 failed: res=%+v err=%v", res, err)
	}
	if res, err := w2.Call(ctx, json.RawMessage(`{"url":"https://app.launchdarkly.com/login","wait_until":"domcontentloaded"}`), nil); err != nil || res.IsError {
		t.Fatalf("worker 2 failed: res=%+v err=%v", res, err)
	}
	if len(sids) != 2 || sids[0] != "t74-i34766" || sids[1] != "t74-i34767" {
		t.Fatalf("session_ids = %v, want [t74-i34766 t74-i34767]", sids)
	}

	// Idle reaper closes both worker sessions after TabIdleTimeout and clears leases.
	later := now.Add(11 * time.Minute)
	closed := b.closeIdleTabs(later)
	if len(closed) != 2 {
		t.Fatalf("closeIdleTabs = %v, want 2 worker sessions closed", closed)
	}
	b.mu.Lock()
	_, lease1 := b.sessionLeases["t74-i34766"]
	_, lease2 := b.sessionLeases["t74-i34767"]
	b.mu.Unlock()
	if lease1 || lease2 {
		t.Fatalf("expected leases cleared on closeTabs, got lease1=%v lease2=%v", lease1, lease2)
	}
	if !b.HasCamoufoxSession("default") {
		t.Fatal("expected default session preserved")
	}
	if len(destroyed) != 2 {
		t.Fatalf("destroyed = %v, want 2 sessions destroyed", destroyed)
	}
}
