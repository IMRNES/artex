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

	// Operator take-over blocks agent browser tool, hand-back allows it.
	inner := actool.Build(actool.Spec{
		Name:   "mcp__browser__browser_click",
		Schema: map[string]any{"type": "object"},
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			return actool.Text("ok"), nil
		},
	})
	wrapped := &sharedBrowserTool{CoreTool: inner, b: b, holder: "t1/i1", label: "task 1", camoufox: true}
	b.SetOperator(true)
	if res, err := wrapped.Call(ctx, json.RawMessage(`{}`), nil); err != nil || !res.IsError {
		t.Fatalf("expected agent call blocked while operator holds control, got res=%+v err=%v", res, err)
	}
	b.SetOperator(false)
	if res, err := wrapped.Call(ctx, json.RawMessage(`{}`), nil); err != nil || res.IsError {
		t.Fatalf("expected agent call allowed after hand-back, got res=%+v err=%v", res, err)
	}

	// Zero-setup Turn-1 navigation without session_id: auto-injects session_id and auto-recovers.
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
	if !strings.Contains(string(navInput), `"session_id":"shared-browser"`) || !strings.Contains(string(navInput), `"require_existing":false`) {
		t.Fatalf("expected auto-injected session_id and require_existing=false, got %s", navInput)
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
