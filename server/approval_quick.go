package server

// approval_quick.go — approval quick actions: passwordless one-click approve/deny links
// inside Feishu/WeCom push notifications.
//
// Security design (hardened from day one, following white-box audit lessons):
//   - Tokens are derived with HMAC(server jwtKey, "approval:{pendingID}:{expires}"),
//     so no new key is introduced; exposure surface = the single decision right of
//     one approval, expiring in 10 minutes.
//   - Single use: consumed tokens go into an in-memory blacklist (for the process
//     lifetime); clearing on restart is acceptable (tokens live only 10 minutes, so
//     old links expire naturally after a restart).
//   - pending state is checked up front: any token for an already-decided pending
//     returns a 409 page.
//   - Decisions are only allow/deny, links are built server-side, and users cannot
//     construct intermediate states.
//
// Experience: tap the link in Feishu on a phone → browser opens → result page is shown
// (green page on success / red page on failure). That is three steps fewer than
// "jump to login → find the approval page → find the button".

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"html"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/Autumn-27/artex/intercept"
)

const approvalQuickTTL = 10 * time.Minute

var (
	quickMu      sync.Mutex
	quickUsed    = map[string]time.Time{} // used token → use time (for lazy cleanup)
	quickUsedMax = 4096
)

// approvalQuickToken generates a one-time approval token for a pending (expiresUnix is the expiry in Unix seconds).
func (s *Server) approvalQuickToken(pendingID int64, expiresUnix int64) string {
	mac := hmac.New(sha256.New, s.jwtKey)
	fmt.Fprintf(mac, "approval:%d:%d", pendingID, expiresUnix)
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// approvalQuickVerify validates the token and its validity window; on success it is recorded as used (single-use semantics).
func (s *Server) approvalQuickVerify(pendingID int64, expiresUnix int64, token string) bool {
	if time.Now().Unix() > expiresUnix {
		return false
	}
	if !hmac.Equal([]byte(s.approvalQuickToken(pendingID, expiresUnix)), []byte(token)) {
		return false
	}
	key := fmt.Sprintf("%d:%d:%s", pendingID, expiresUnix, token)
	quickMu.Lock()
	defer quickMu.Unlock()
	if _, used := quickUsed[key]; used {
		return false
	}
	// Lazy cleanup: drop expired entries once over the cap (approximated by issue time — triggering on map size is enough)
	if len(quickUsed) >= quickUsedMax {
		quickUsed = map[string]time.Time{}
	}
	quickUsed[key] = time.Now()
	return true
}

// serveApprovalQuick GET /approval-quick?pid=..&exp=..&d=allow|deny&t=..
// Returns a minimal HTML result page (opened directly in a mobile browser).
func (s *Server) serveApprovalQuick(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.interceptor == nil {
		s.approvalQuickPage(w, 503, "Unavailable", "Approvals are not available on this server")
		return
	}
	q := r.URL.Query()
	pid, err1 := strconv.ParseInt(q.Get("pid"), 10, 64)
	exp, err2 := strconv.ParseInt(q.Get("exp"), 10, 64)
	decision := q.Get("d")
	token := q.Get("t")
	if err1 != nil || err2 != nil || (decision != "allow" && decision != "deny") || token == "" {
		s.approvalQuickPage(w, 400, "Invalid link", "Missing or malformed parameters")
		return
	}
	if !s.approvalQuickVerify(pid, exp, token) {
		s.approvalQuickPage(w, 401, "Link expired", "The token expired or was already used; please handle it on the platform's \"Approvals & Audit\" page")
		return
	}
	if err := s.m.interceptor.Decide(pid, decision == "allow", "approval-quick", clientIP(r, s.trustedProxies)); err != nil {
		// Common case: the same link was tapped twice (first succeeded, second lands here).
		if errors.Is(err, intercept.ErrAlreadyDecided) {
			s.approvalQuickPage(w, 409, "Already handled", "This approval already has a decision (this link is single-use). To change it, go to the platform's \"Approvals & Audit\" page.")
			return
		}
		s.approvalQuickPage(w, 409, "Failed", err.Error())
		return
	}
	label := "Approved"
	if decision == "deny" {
		label = "Denied"
	}
	s.approvalQuickPage(w, 200, label, fmt.Sprintf("Approval #%d processed; the task will continue.", pid))
}

// approvalQuickPage renders the result page (inline styles, no external dependencies).
func (s *Server) approvalQuickPage(w http.ResponseWriter, code int, title, detail string) {
	ok := code == 200
	bg, fg := "#0b3d2b", "#00ff88"
	if !ok {
		bg, fg = "#431216", "#ff7a90"
	}
	// A one-shot approval link must never be replayed or cached by a proxy or browser.
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.WriteHeader(code)
	esc := html.EscapeString
	fmt.Fprintf(w, `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Approval - %s</title></head>
<body style="margin:0;font-family:system-ui;background:%s;color:%s;display:flex;align-items:center;justify-content:center;min-height:100vh">
<div style="text-align:center;padding:32px">
<div style="font-size:56px;margin-bottom:12px">%s</div>
<div style="font-size:24px;font-weight:700">%s</div>
<div style="opacity:.75;margin-top:8px;font-size:14px">%s</div>
</div></body></html>`, esc(title), bg, fg, map[bool]string{true: "✅", false: "⚠️"}[ok], esc(title), esc(detail))
}

// notifyPublicBaseURL reads the push callback base URL (settings notify_public_base_url).
func (s *Server) notifyPublicBaseURL() string {
	if s.m == nil || s.m.pg == nil {
		return ""
	}
	v, ok, err := s.m.pg.GetSetting(settingNotifyPublicBaseURL)
	if err != nil || !ok {
		return ""
	}
	return trimTrailingSlash(v)
}
