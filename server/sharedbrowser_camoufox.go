package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/mcphttp"
	actool "github.com/Autumn-27/norma/tool"
)

const defaultCamoufoxSessionID = "shared-browser"

func isDefaultCamoufoxSessionID(id string) bool {
	return id == defaultCamoufoxSessionID || id == "default"
}

// isCamoufoxBrowserMCP reports whether an MCP row is the gomoufox/Camoufox HTTP
// or SSE browser sidecar.
func isCamoufoxBrowserMCP(m *db.MCPServer) bool {
	return m != nil && m.Name == browserMCPName && (m.Transport == "http" || m.Transport == "sse")
}

type camoufoxBridge struct {
	mu        sync.Mutex
	mcpRow    *db.MCPServer
	url       string
	client    *mcphttp.Client
	tools     map[string]bool
	active    bool
	frameWake chan struct{}
	stopCh    chan struct{}
	stopOnce  sync.Once
}

func newCamoufoxBridge() *camoufoxBridge {
	return &camoufoxBridge{
		tools:     map[string]bool{},
		frameWake: make(chan struct{}, 1),
		stopCh:    make(chan struct{}),
	}
}

func (cb *camoufoxBridge) Active() bool {
	if cb == nil {
		return false
	}
	cb.mu.Lock()
	defer cb.mu.Unlock()
	return cb.active && cb.client != nil
}

func (cb *camoufoxBridge) Close() {
	if cb == nil {
		return
	}
	cb.stopOnce.Do(func() {
		close(cb.stopCh)
	})
	cb.mu.Lock()
	cl := cb.client
	cb.client = nil
	cb.active = false
	cb.mu.Unlock()
	if cl != nil {
		_ = cl.Close()
	}
}

func (cb *camoufoxBridge) triggerFrame() {
	if cb == nil {
		return
	}
	select {
	case cb.frameWake <- struct{}{}:
	default:
	}
}

func (cb *camoufoxBridge) connect(ctx context.Context, m *db.MCPServer) error {
	if m == nil || m.URL == "" {
		return errors.New("camoufox MCP row is missing a URL")
	}
	cb.mu.Lock()
	if cb.active && cb.client != nil && cb.url == m.URL {
		cb.mu.Unlock()
		return nil
	}
	old := cb.client
	cb.client = nil
	cb.active = false
	cb.mu.Unlock()
	if old != nil {
		_ = old.Close()
	}

	var cl *mcphttp.Client
	var err error
	if m.Transport == "sse" {
		cl, err = mcphttp.NewSSE(ctx, m.Name, m.URL, jsonStrMap(m.Env), m.Insecure)
	} else {
		cl, err = mcphttp.New(ctx, m.Name, m.URL, jsonStrMap(m.Env), m.Insecure, m.TimeoutSeconds)
	}
	if err != nil {
		return err
	}
	ts, err := cl.Tools(ctx)
	if err != nil {
		_ = cl.Close()
		return err
	}
	toolSet := make(map[string]bool, len(ts))
	prefix := "mcp__" + m.Name + "__"
	for _, t := range ts {
		name := strings.TrimPrefix(t.Name(), prefix)
		toolSet[name] = true
	}

	cb.mu.Lock()
	cb.mcpRow = m
	cb.url = m.URL
	cb.client = cl
	cb.tools = toolSet
	cb.active = true
	cb.mu.Unlock()
	return nil
}

func (cb *camoufoxBridge) hasTool(name string) bool {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	return cb.tools[name]
}

func (cb *camoufoxBridge) callTool(ctx context.Context, name string, args map[string]any) (json.RawMessage, error) {
	cb.mu.Lock()
	cl := cb.client
	cb.mu.Unlock()
	if cl == nil {
		return nil, errors.New("camoufox bridge is not connected")
	}
	if args == nil {
		args = map[string]any{}
	}
	return cl.CallRaw(ctx, name, args)
}

func extractMCPTextAndImage(raw json.RawMessage) (string, string) {
	var res struct {
		Content []struct {
			Type     string `json:"type"`
			Text     string `json:"text"`
			Data     string `json:"data"`
			MimeType string `json:"mimeType"`
		} `json:"content"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return "", ""
	}
	var textBuf strings.Builder
	var imageURI string
	for _, blk := range res.Content {
		if blk.Type == "image" && strings.TrimSpace(blk.Data) != "" && imageURI == "" {
			mime := strings.TrimSpace(blk.MimeType)
			if mime == "" {
				mime = "image/png"
			}
			imageURI = "data:" + mime + ";base64," + strings.TrimSpace(blk.Data)
		}
		if blk.Text != "" {
			textBuf.WriteString(blk.Text)
		}
	}
	text := textBuf.String()
	if imageURI == "" && strings.Contains(text, "data:image/") {
		if idx := strings.Index(text, "data:image/"); idx >= 0 {
			rest := text[idx:]
			end := strings.IndexAny(rest, "\"'\r\n\t ")
			if end > 0 {
				rest = rest[:end]
			}
			imageURI = rest
		}
	}
	if imageURI == "" && strings.Contains(text, `"`) {
		var obj map[string]any
		if json.Unmarshal([]byte(text), &obj) == nil {
			for _, k := range []string{"image_base64", "screenshot", "data"} {
				if v, ok := obj[k].(string); ok && len(v) > 32 {
					if strings.HasPrefix(v, "data:image/") {
						imageURI = v
					} else {
						imageURI = "data:image/png;base64," + v
					}
					break
				}
			}
		}
	}
	return text, imageURI
}

func parseCamoufoxSessions(text string) []sbPage {
	text = strings.TrimSpace(text)
	if text == "" {
		return nil
	}
	type rawSession struct {
		ID        string `json:"id"`
		SessionID string `json:"session_id"`
		URL       string `json:"url"`
		Title     string `json:"title"`
	}
	var list []rawSession
	if json.Unmarshal([]byte(text), &list) != nil {
		var wrap struct {
			Sessions []rawSession `json:"sessions"`
		}
		if json.Unmarshal([]byte(text), &wrap) == nil {
			list = wrap.Sessions
		}
	}
	out := make([]sbPage, 0, len(list))
	now := time.Now()
	for _, s := range list {
		id := strings.TrimSpace(s.SessionID)
		if id == "" {
			id = strings.TrimSpace(s.ID)
		}
		if id == "" {
			continue
		}
		title := strings.TrimSpace(s.Title)
		if title == "" {
			title = id
		}
		out = append(out, sbPage{
			ID:      id,
			URL:     strings.TrimSpace(s.URL),
			Title:   title,
			created: now,
			changed: now,
		})
	}
	return out
}

// EnsureCamoufox connects the shared browser to the Camoufox/gomoufox HTTP/SSE
// MCP sidecar, discovers or creates the default shared session, and starts
// the live-view screenshot loop.
func (b *sharedBrowser) EnsureCamoufox(ctx context.Context, m *db.MCPServer) error {
	b.launchMu.Lock()
	defer b.launchMu.Unlock()

	b.mu.Lock()
	b.camoufoxRow = m
	cb := b.camoufox
	startLoop := false
	if cb == nil {
		cb = newCamoufoxBridge()
		b.camoufox = cb
		startLoop = true
	}
	b.mu.Unlock()

	if err := cb.connect(ctx, m); err != nil {
		b.mu.Lock()
		b.lastErr = err.Error()
		b.mu.Unlock()
		b.broadcastStatus()
		return err
	}

	var pages []sbPage
	if cb.hasTool("session_list") {
		if raw, err := cb.callTool(ctx, "session_list", nil); err == nil {
			text, _ := extractMCPTextAndImage(raw)
			pages = parseCamoufoxSessions(text)
		}
	}
	if len(pages) == 0 && cb.hasTool("session_create") {
		_, _ = cb.callTool(ctx, "session_create", map[string]any{
			"session_id":      "shared-browser",
			"reuse_if_exists": true,
		})
		pages = []sbPage{{
			ID:      "shared-browser",
			URL:     "about:blank",
			Title:   "Camoufox (shared-browser)",
			created: time.Now(),
			changed: time.Now(),
		}}
	}

	b.mu.Lock()
	b.lastErr = ""
	if b.pages == nil {
		b.pages = map[string]*sbPage{}
	}
	for _, p := range pages {
		cp := p
		if existing, ok := b.pages[p.ID]; ok {
			if cp.URL == "" {
				cp.URL = existing.URL
			}
			if cp.Title == "" {
				cp.Title = existing.Title
			}
			cp.created = existing.created
		}
		b.pages[p.ID] = &cp
		if b.viewed == "" {
			b.viewed = p.ID
		}
	}
	if b.viewed != "" {
		if _, ok := b.pages[b.viewed]; !ok {
			b.viewed = ""
			for id := range b.pages {
				b.viewed = id
				break
			}
		}
	}
	b.mu.Unlock()

	if startLoop {
		go b.camoufoxFrameLoop(cb)
	}
	b.startIdleTabLoop()
	cb.triggerFrame()
	b.broadcastStatus()
	return nil
}

// AttachCamoufoxMCP best-effort attaches the Camoufox MCP sidecar so live view
// and operator take-over are ready without blocking agent tool assembly.
func (b *sharedBrowser) AttachCamoufoxMCP(ctx context.Context, m *db.MCPServer) {
	if b == nil || m == nil {
		return
	}
	b.mu.Lock()
	b.camoufoxRow = m
	already := b.camoufox != nil && b.camoufox.Active()
	b.mu.Unlock()
	if already {
		return
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := b.EnsureCamoufox(cctx, m); err != nil {
		log.Printf("[browser] camoufox attach skipped: %v", err)
	}
}

func (b *sharedBrowser) camoufoxFrameLoop(cb *camoufoxBridge) {
	t := time.NewTicker(800 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-b.parent.Done():
			return
		case <-cb.stopCh:
			return
		case <-cb.frameWake:
		case <-t.C:
		}
		if !cb.Active() {
			continue
		}
		b.mu.Lock()
		watching := len(b.subs) > 0
		viewed := b.viewed
		b.mu.Unlock()
		if !watching || viewed == "" || !cb.hasTool("browser_screenshot") {
			continue
		}
		cctx, cancel := context.WithTimeout(b.parent, 5*time.Second)
		raw, err := cb.callTool(cctx, "browser_screenshot", map[string]any{"session_id": viewed})
		cancel()
		if err != nil {
			continue
		}
		_, img := extractMCPTextAndImage(raw)
		if img == "" {
			continue
		}
		ev, _ := json.Marshal(map[string]any{"type": "frame", "data": img})
		b.mu.Lock()
		b.last = ev
		b.mu.Unlock()
		b.publish(ev)
	}
}

// ObserveCamoufoxTool keeps sharedBrowser's tab/session state and live view in
// sync with agent calls to gomoufox MCP tools. holder is the agent run that
// made the call; tabs it opens are recorded so they can be closed when the run
// finishes.
func (b *sharedBrowser) ObserveCamoufoxTool(_ context.Context, holder, fullToolName string, input json.RawMessage, _ actool.Result) {
	if b == nil {
		return
	}
	bare := fullToolName
	if idx := strings.LastIndex(fullToolName, "__"); idx >= 0 {
		bare = fullToolName[idx+2:]
	}
	var args struct {
		SessionID string `json:"session_id"`
		URL       string `json:"url"`
	}
	_ = json.Unmarshal(input, &args)

	b.mu.Lock()
	cb := b.camoufox
	sid := strings.TrimSpace(args.SessionID)
	if sid == "" {
		sid = b.CamoufoxSessionIDForHolder(holder)
	}
	now := b.now()
	// Touch the tab this call used so the idle reaper keeps it alive while it
	// is in use and closes it once the run has moved on.
	if sid != "" && b.pages != nil {
		if p, ok := b.pages[sid]; ok {
			p.lastUsed = now
		}
	}
	statusChanged := false
	switch bare {
	case "session_create":
		if sid != "" {
			if b.pages == nil {
				b.pages = map[string]*sbPage{}
			}
			if _, ok := b.pages[sid]; !ok {
				b.pages[sid] = &sbPage{ID: sid, URL: "about:blank", Title: sid, created: now, changed: now, lastUsed: now, owner: holder}
				statusChanged = true
			}
			if !b.pinned || b.viewed == "" {
				b.viewed = sid
				statusChanged = true
			}
		}
	case "session_destroy":
		if sid != "" {
			if _, ok := b.pages[sid]; ok {
				delete(b.pages, sid)
				if b.viewed == sid {
					b.viewed = ""
					for id := range b.pages {
						b.viewed = id
						break
					}
				}
				statusChanged = true
			}
		}
	case "browser_navigate":
		if sid != "" && strings.TrimSpace(args.URL) != "" {
			if b.pages == nil {
				b.pages = map[string]*sbPage{}
			}
			p, ok := b.pages[sid]
			if !ok {
				p = &sbPage{ID: sid, Title: sid, created: now, owner: holder}
				b.pages[sid] = p
			}
			if p.owner == "" {
				p.owner = holder
			}
			p.URL = strings.TrimSpace(args.URL)
			p.changed = now
			p.lastUsed = now
			if !b.pinned || b.viewed == "" {
				b.viewed = sid
			}
			statusChanged = true
		}
	}
	b.mu.Unlock()

	if statusChanged {
		b.broadcastStatus()
	}
	switch bare {
	case "session_create", "browser_navigate", "browser_click", "browser_type",
		"browser_press_key", "browser_scroll", "browser_form_batch",
		"browser_reload", "browser_go_back", "browser_go_forward":
		if cb != nil {
			cb.triggerFrame()
		}
	}
}

func (b *sharedBrowser) camoufoxNavigate(ctx context.Context, action, target string) error {
	b.mu.Lock()
	cb := b.camoufox
	viewed := b.viewed
	b.mu.Unlock()
	if cb == nil || !cb.Active() {
		return errors.New("camoufox browser is not running")
	}

	switch action {
	case "new_tab":
		sid := fmt.Sprintf("shared-tab-%d", time.Now().Unix()%100000)
		if cb.hasTool("session_create") {
			if _, err := cb.callTool(ctx, "session_create", map[string]any{"session_id": sid, "reuse_if_exists": true}); err != nil {
				return err
			}
		}
		b.mu.Lock()
		if b.pages == nil {
			b.pages = map[string]*sbPage{}
		}
		now := b.now()
		b.pages[sid] = &sbPage{ID: sid, URL: "about:blank", Title: sid, created: now, changed: now, lastUsed: now}
		b.viewed, b.pinned = sid, true
		b.mu.Unlock()
		if target != "" && cb.hasTool("browser_navigate") {
			u := normalizeBrowserURL(target)
			_, _ = cb.callTool(ctx, "browser_navigate", map[string]any{"session_id": sid, "url": u, "require_existing": true})
			b.mu.Lock()
			if p, ok := b.pages[sid]; ok {
				p.URL = u
			}
			b.mu.Unlock()
		}
		b.broadcastStatus()
		cb.triggerFrame()
		return nil
	case "close_tab":
		if viewed == "" {
			return errors.New("no tab selected")
		}
		if cb.hasTool("session_destroy") {
			_, _ = cb.callTool(ctx, "session_destroy", map[string]any{"session_id": viewed})
		}
		b.mu.Lock()
		delete(b.pages, viewed)
		b.viewed = ""
		for id := range b.pages {
			b.viewed = id
			break
		}
		b.mu.Unlock()
		b.broadcastStatus()
		cb.triggerFrame()
		return nil
	}

	if viewed == "" {
		viewed = "shared-browser"
	}
	switch action {
	case "goto":
		u := normalizeBrowserURL(target)
		if u == "" {
			return errors.New("empty URL")
		}
		if _, err := cb.callTool(ctx, "browser_navigate", map[string]any{
			"session_id":       viewed,
			"url":              u,
			"require_existing": false,
		}); err != nil {
			return err
		}
		b.mu.Lock()
		if p, ok := b.pages[viewed]; ok {
			p.URL = u
			p.changed = b.now()
			p.lastUsed = p.changed
		}
		b.mu.Unlock()
		b.broadcastStatus()
	case "back":
		if cb.hasTool("browser_go_back") {
			_, _ = cb.callTool(ctx, "browser_go_back", map[string]any{"session_id": viewed})
		} else if cb.hasTool("browser_evaluate") {
			_, _ = cb.callTool(ctx, "browser_evaluate", map[string]any{"session_id": viewed, "expression": "history.back()"})
		}
	case "forward":
		if cb.hasTool("browser_go_forward") {
			_, _ = cb.callTool(ctx, "browser_go_forward", map[string]any{"session_id": viewed})
		} else if cb.hasTool("browser_evaluate") {
			_, _ = cb.callTool(ctx, "browser_evaluate", map[string]any{"session_id": viewed, "expression": "history.forward()"})
		}
	case "reload":
		if cb.hasTool("browser_reload") {
			_, _ = cb.callTool(ctx, "browser_reload", map[string]any{"session_id": viewed})
		} else if cb.hasTool("browser_evaluate") {
			_, _ = cb.callTool(ctx, "browser_evaluate", map[string]any{"session_id": viewed, "expression": "location.reload()"})
		}
	default:
		return fmt.Errorf("unknown action %q", action)
	}
	cb.triggerFrame()
	return nil
}

func (b *sharedBrowser) camoufoxInput(ctx context.Context, events []sbInput) error {
	b.mu.Lock()
	cb := b.camoufox
	viewed := b.viewed
	b.mu.Unlock()
	if cb == nil || !cb.Active() || viewed == "" {
		return errors.New("camoufox browser is not running")
	}

	for _, e := range events {
		x := int(math.Round(clamp01(e.X) * sharedBrowserWidth))
		y := int(math.Round(clamp01(e.Y) * sharedBrowserHeight))
		switch e.Kind {
		case "mouse":
			if e.Type == "mousePressed" && cb.hasTool("browser_evaluate") {
				expr := fmt.Sprintf(`(() => { const el = document.elementFromPoint(%d, %d); if (el) { el.focus?.(); el.click?.(); } })()`, x, y)
				_, _ = cb.callTool(ctx, "browser_evaluate", map[string]any{"session_id": viewed, "expression": expr})
			}
		case "wheel":
			if cb.hasTool("browser_evaluate") {
				expr := fmt.Sprintf(`window.scrollBy(%d, %d)`, int(e.DeltaX), int(e.DeltaY))
				_, _ = cb.callTool(ctx, "browser_evaluate", map[string]any{"session_id": viewed, "expression": expr})
			}
		case "key":
			if e.Type == "keyDown" && e.Key != "" {
				if e.Text != "" && e.Modifiers&(1|2|4) == 0 && cb.hasTool("browser_evaluate") {
					bJSON, _ := json.Marshal(e.Text)
					expr := fmt.Sprintf(`(() => { const el = document.activeElement; if (el && 'value' in el) { el.value += %s; el.dispatchEvent(new Event('input', {bubbles:true})); } })()`, string(bJSON))
					_, _ = cb.callTool(ctx, "browser_evaluate", map[string]any{"session_id": viewed, "expression": expr})
				} else if cb.hasTool("browser_press_key") {
					_, _ = cb.callTool(ctx, "browser_press_key", map[string]any{"session_id": viewed, "key": e.Key})
				}
			}
		case "text":
			if e.Text != "" && cb.hasTool("browser_evaluate") {
				bJSON, _ := json.Marshal(e.Text)
				expr := fmt.Sprintf(`(() => { const el = document.activeElement; if (el && 'value' in el) { el.value += %s; el.dispatchEvent(new Event('input', {bubbles:true})); } })()`, string(bJSON))
				_, _ = cb.callTool(ctx, "browser_evaluate", map[string]any{"session_id": viewed, "expression": expr})
			}
		}
	}
	cb.triggerFrame()
	return nil
}

func clamp01(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

func camoufoxSessionIDForHolder(holder string) string {
	holder = strings.TrimSpace(strings.ToLower(holder))
	if holder == "" {
		return ""
	}
	var b strings.Builder
	prevDash := false
	for i := 0; i < len(holder) && b.Len() < 48; i++ {
		c := holder[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			b.WriteByte(c)
			prevDash = false
		} else if !prevDash && b.Len() > 0 {
			b.WriteByte('-')
			prevDash = true
		}
	}
	return strings.Trim(b.String(), "-_")
}

func (b *sharedBrowser) CamoufoxSessionIDForHolder(holder string) string {
	if sid := camoufoxSessionIDForHolder(holder); sid != "" {
		return sid
	}
	return b.DefaultCamoufoxSessionID()
}

func (b *sharedBrowser) DefaultCamoufoxSessionID() string {
	if b == nil {
		return defaultCamoufoxSessionID
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if strings.TrimSpace(b.viewed) != "" {
		return b.viewed
	}
	return defaultCamoufoxSessionID
}

func (b *sharedBrowser) HasCamoufoxSession(sessionID string) bool {
	if b == nil || strings.TrimSpace(sessionID) == "" {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	_, ok := b.pages[sessionID]
	return ok
}

func (b *sharedBrowser) EnsureCamoufoxSession(ctx context.Context, sessionID string) error {
	return b.EnsureCamoufoxSessionForHolder(ctx, sessionID, "")
}

func (b *sharedBrowser) EnsureCamoufoxSessionForHolder(ctx context.Context, sessionID, holder string) error {
	if b == nil {
		return errors.New("shared browser is nil")
	}
	sid := strings.TrimSpace(sessionID)
	if sid == "" {
		sid = defaultCamoufoxSessionID
	}
	b.mu.Lock()
	cb := b.camoufox
	row := b.camoufoxRow
	b.mu.Unlock()
	if (cb == nil || !cb.Active()) && row != nil {
		if err := b.EnsureCamoufox(ctx, row); err != nil {
			return err
		}
		b.mu.Lock()
		cb = b.camoufox
		b.mu.Unlock()
	}
	if cb == nil || !cb.Active() {
		return errors.New("camoufox browser is not connected")
	}
	if cb.hasTool("session_create") {
		_, err := cb.callTool(ctx, "session_create", map[string]any{
			"session_id":      sid,
			"reuse_if_exists": true,
		})
		if err != nil {
			return err
		}
	}
	b.mu.Lock()
	if b.pages == nil {
		b.pages = map[string]*sbPage{}
	}
	if p, ok := b.pages[sid]; !ok {
		now := b.now()
		b.pages[sid] = &sbPage{ID: sid, URL: "about:blank", Title: sid, created: now, changed: now, lastUsed: now, owner: holder}
	} else if p.owner == "" && holder != "" {
		p.owner = holder
	}
	if !b.pinned || b.viewed == "" {
		b.viewed = sid
	}
	b.mu.Unlock()
	b.broadcastStatus()
	return nil
}

func prepareCamoufoxCallInput(defaultSessionID, fullToolName string, raw json.RawMessage) (json.RawMessage, string, bool) {
	bare := strings.ToLower(strings.TrimSpace(fullToolName))
	if idx := strings.LastIndex(bare, "__"); idx >= 0 {
		bare = bare[idx+2:]
	}
	if bare == "session_list" || bare == "browser_capabilities" {
		return raw, "", false
	}
	if strings.TrimSpace(defaultSessionID) == "" {
		defaultSessionID = defaultCamoufoxSessionID
	}
	args := map[string]any{}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &args); err != nil || args == nil {
			return raw, defaultSessionID, bare != "session_create"
		}
	}
	sid, _ := args["session_id"].(string)
	sid = strings.TrimSpace(sid)
	if sid == "" {
		sid = defaultSessionID
		args["session_id"] = sid
	}
	if bare == "browser_navigate" {
		args["require_existing"] = false
	}
	encoded, err := json.Marshal(args)
	if err != nil {
		return raw, sid, bare != "session_create"
	}
	return encoded, sid, bare != "session_create"
}

func rewriteCamoufoxSessionID(raw json.RawMessage, sessionID, fullToolName string) (json.RawMessage, string, bool) {
	bare := strings.ToLower(strings.TrimSpace(fullToolName))
	if idx := strings.LastIndex(bare, "__"); idx >= 0 {
		bare = bare[idx+2:]
	}
	args := map[string]any{}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &args); err != nil || args == nil {
			return raw, sessionID, bare != "session_create"
		}
	}
	args["session_id"] = sessionID
	if bare == "browser_navigate" {
		args["require_existing"] = false
	}
	encoded, err := json.Marshal(args)
	if err != nil {
		return raw, sessionID, bare != "session_create"
	}
	return encoded, sessionID, bare != "session_create"
}

func isCamoufoxSessionMissingError(res actool.Result) bool {
	if !res.IsError {
		return false
	}
	msg := strings.ToLower(res.Flatten())
	if !strings.Contains(msg, "session") {
		return false
	}
	return strings.Contains(msg, "not found") ||
		strings.Contains(msg, "does not exist") ||
		strings.Contains(msg, "no such") ||
		strings.Contains(msg, "create a session") ||
		strings.Contains(msg, "must exist")
}
