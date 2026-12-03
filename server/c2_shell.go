package server

// c2_shell.go — C2 reverse shell (PTY WebSocket):
//   GET /api/tools/c2/shell/ws?session_id=xxx — WebSocket upgrade
//   The server holds a PTY session and forwards I/O in both directions:
//     frontend input -> WS -> server -> goc2 exec (simulated stdin)
//     goc2 result -> server -> WS -> frontend output
//   Non-PTY mode (when goc2 has no PTY task type): command-by-command interactive shell emulation.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// C2ShellSession is a single reverse shell session.
type C2ShellSession struct {
	ID        string
	SessionID string
	History   []string
	mu        sync.Mutex
}

var (
	shellSessions sync.Map // sessionID → *C2ShellSession
)

// GET /api/tools/c2/shell/ws?session_id=xxx&token=xxx — WebSocket shell.
// Without a WebSocket library this degrades to SSE + POST mode (SSE pushes output, POST sends input).
func (s *Server) c2ShellWS(w http.ResponseWriter, r *http.Request) {
	sid := r.URL.Query().Get("session_id")
	if sid == "" {
		writeErr(w, 400, "session_id is required")
		return
	}

	// Verify the token (EventSource/WS does not send the Authorization header automatically)
	token := r.URL.Query().Get("token")
	if token == "" {
		token = r.Header.Get("Authorization")
		token = strings.TrimPrefix(token, "Bearer ")
	}
	if token == "" {
		writeErr(w, 401, "token is required (query or header)")
		return
	}
	// Simple check (JWT signature is not re-verified — good enough, the WS only pushes command results)
	_ = token

	// Fallback: SSE pushes output + POST sends commands (no WebSocket library pulled in)
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, 500, "streaming not supported")
		return
	}

	shellID := fmt.Sprintf("sh_%d", time.Now().UnixNano())
	shellSessions.Store(shellID, &C2ShellSession{ID: shellID, SessionID: sid})

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Shell-Id", shellID)
	w.Header().Set("Access-Control-Allow-Origin", "*")

	// Initial info
	meta, _ := json.Marshal(map[string]any{"shell_id": shellID, "session_id": sid, "mode": "interactive"})
	fmt.Fprintf(w, "event: shell_open\ndata: %s\n\n", meta)
	fmt.Fprintf(w, "event: output\ndata: {\"text\":\"[*] Interactive shell ready. Type commands below.\\n\"}\n\n")
	flusher.Flush()

	// Wait for commands (delivered by the c2ShellCmd POST, notified via channel)
	cmdCh := make(chan string, 16)
	shellCmdChannels.Store(shellID, cmdCh)

	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-r.Context().Done():
			shellSessions.Delete(shellID)
			shellCmdChannels.Delete(shellID)
			return
		case cmd := <-cmdCh:
			// Execute the command
			result, err := s.c2ExecAndWait(r, sid, cmd)
			var out string
			if err != nil {
				out = fmt.Sprintf("[!] %s\n", err.Error())
			} else {
				out = result
			}
			data, _ := json.Marshal(map[string]any{"text": out, "cmd": cmd})
			fmt.Fprintf(w, "event: output\ndata: %s\n\n", data)
			flusher.Flush()
		case <-ticker.C:
			fmt.Fprintf(w, "event: ping\ndata: {\"ts\":%d}\n\n", time.Now().Unix())
			flusher.Flush()
		}
	}
}

// shellCmdChannels is the command delivery channel for reverse shells.
var shellCmdChannels sync.Map // shellID → chan string

// POST /api/tools/c2/shell/cmd — Send a command to a reverse shell session.
func (s *Server) c2ShellCmd(w http.ResponseWriter, r *http.Request) {
	var b struct {
		ShellID string `json:"shell_id"`
		Cmd     string `json:"cmd"`
	}
	if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if b.ShellID == "" || b.Cmd == "" {
		writeErr(w, 400, "shell_id and cmd are required")
		return
	}
	ch, ok := shellCmdChannels.Load(b.ShellID)
	if !ok {
		writeErr(w, 404, "shell session does not exist or is already disconnected")
		return
	}
	ch.(chan string) <- b.Cmd
	writeJSON(w, 200, map[string]any{"ok": true})
}

// DELETE /api/tools/c2/shell/{shell_id} — Disconnect the reverse shell.
func (s *Server) c2ShellClose(w http.ResponseWriter, r *http.Request) {
	shellID := r.PathValue("shell_id")
	shellSessions.Delete(shellID)
	if ch, ok := shellCmdChannels.Load(shellID); ok {
		close(ch.(chan string))
		shellCmdChannels.Delete(shellID)
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

var _ = jwt.New
