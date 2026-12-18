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
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/notify"
)

func TestApprovalQuickTokenSingleUse(t *testing.T) {
	s := &Server{jwtKey: []byte("approval-quick-test-key")}
	exp := time.Now().Add(time.Minute).Unix()
	tok := s.approvalQuickToken(42, exp)
	if len(tok) == 0 || strings.ContainsAny(tok, "+/=") {
		t.Fatalf("token not url-safe: %q", tok)
	}
	if s.approvalQuickToken(43, exp) == tok {
		t.Fatal("token does not bind the pending id")
	}
	// Expired tokens are rejected before touching the used set.
	if s.approvalQuickVerify(42, time.Now().Add(-time.Second).Unix(), tok) {
		t.Fatal("expired token accepted")
	}
	if !s.approvalQuickVerify(42, exp, tok) {
		t.Fatal("valid token rejected")
	}
	if s.approvalQuickVerify(42, exp, tok) {
		t.Fatal("token accepted twice")
	}
	// A token minted for another pending id never verifies.
	if s.approvalQuickVerify(43, exp, tok) {
		t.Fatal("token accepted for another pending id")
	}
}

func TestServeApprovalQuickRejectsMalformedLinks(t *testing.T) {
	t.Cleanup(func() {
		quickMu.Lock()
		quickUsed = map[string]time.Time{}
		quickMu.Unlock()
	})
	s := &Server{m: &Manager{interceptor: intercept.New(nil)}, jwtKey: []byte("approval-quick-test-key")}
	exp := time.Now().Add(time.Minute).Unix()
	goodTok := s.approvalQuickToken(7, exp)
	cases := []struct {
		name   string
		query  string
		status int
	}{
		{"missing params", "", 400},
		{"bad decision", "pid=7&exp=" + itoa64(int64(exp)) + "&d=maybe&t=" + goodTok, 400},
		{"missing token", "pid=7&exp=" + itoa64(int64(exp)) + "&d=allow", 400},
		{"bad pid", "pid=x&exp=" + itoa64(int64(exp)) + "&d=allow&t=" + goodTok, 400},
		{"wrong token", "pid=7&exp=" + itoa64(int64(exp)) + "&d=allow&t=AAAA", 401},
		{"expired token", "pid=7&exp=" + itoa64(time.Now().Add(-time.Hour).Unix()) + "&d=allow&t=" + goodTok, 401},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/approval-quick?"+tc.query, nil)
			w := httptest.NewRecorder()
			s.serveApprovalQuick(w, r)
			if w.Code != tc.status {
				t.Fatalf("status = %d, want %d: %s", w.Code, tc.status, w.Body.String())
			}
			if got := w.Header().Get("Cache-Control"); got != "no-store" {
				t.Fatalf("Cache-Control = %q, want no-store", got)
			}
			if got := w.Header().Get("Content-Type"); !strings.HasPrefix(got, "text/html") {
				t.Fatalf("Content-Type = %q", got)
			}
		})
	}
}

func TestServeApprovalQuickNilInterceptor(t *testing.T) {
	s := &Server{}
	for _, srv := range []*Server{s, {m: &Manager{}}} {
		w := httptest.NewRecorder()
		srv.serveApprovalQuick(w, httptest.NewRequest(http.MethodGet, "/approval-quick?pid=1&exp=1&d=allow&t=x", nil))
		if w.Code != http.StatusServiceUnavailable {
			t.Fatalf("status = %d, want 503: %s", w.Code, w.Body.String())
		}
	}
}

func TestApprovalQuickPageEscapesHTML(t *testing.T) {
	s := &Server{}
	w := httptest.NewRecorder()
	s.approvalQuickPage(w, 409, `<script>alert(1)</script>`, `bad "detail" & <b>x</b>`)
	body := w.Body.String()
	if strings.Contains(body, "<script>") || strings.Contains(body, "<b>") {
		t.Fatalf("unescaped HTML in result page: %s", body)
	}
	if !strings.Contains(body, "&lt;script&gt;") || !strings.Contains(body, "&amp;") {
		t.Fatalf("expected escaped title and detail: %s", body)
	}
	if got := w.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
}

func TestApprovalQuickRouteMountsOutsideAuth(t *testing.T) {
	s := &Server{m: &Manager{interceptor: intercept.New(nil)}, jwtKey: []byte("approval-quick-test-key")}
	h := s.Handler()
	r := httptest.NewRequest(http.MethodGet, "/approval-quick?pid=1&exp="+itoa64(time.Now().Add(time.Minute).Unix())+"&d=allow&t=bad", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	// The token check runs before any auth: the handler answered, not the SPA.
	if w.Code != 401 || !strings.Contains(w.Body.String(), "Link expired") {
		t.Fatalf("route not mounted: %d %s", w.Code, w.Body.String())
	}
}

func TestApprovalEventSummaryQuickLinksRoundTrip(t *testing.T) {
	s := &Server{jwtKey: []byte("approval-quick-test-key")}
	exp := time.Now().Add(time.Minute).Unix()
	tok := s.approvalQuickToken(99, exp)
	summary := approvalEventSummary(99, "task-1", "mainagent", "Bash", "blocked reason", "https://artex.example.com/", exp, tok)
	// The links must be parseable URLs whose token verifies for each decision.
	for _, decision := range []string{"allow", "deny"} {
		marker := "](" + "https://artex.example.com/approval-quick?"
		idx := strings.Index(summary, marker)
		if idx < 0 {
			t.Fatalf("missing approval link in summary: %q", summary)
		}
		// Find the link that ends with d=<decision>.
		var link string
		rest := summary[idx+2:]
		for len(rest) > 0 {
			end := strings.Index(rest, ")")
			if end < 0 {
				break
			}
			cand := rest[:end]
			if strings.HasSuffix(cand, "d="+decision) {
				link = cand
				break
			}
			rest = rest[end+1:]
			next := strings.Index(rest, "](")
			if next < 0 {
				break
			}
			rest = rest[next+2:]
		}
		if link == "" {
			t.Fatalf("no %s link in summary: %q", decision, summary)
		}
		r := httptest.NewRequest(http.MethodGet, link, nil)
		q := r.URL.Query()
		if q.Get("pid") != "99" || q.Get("t") != tok || q.Get("d") != decision {
			t.Fatalf("%s link query = %v", decision, q)
		}
		if got := q.Get("exp"); got != itoa64(exp) {
			t.Fatalf("exp = %q, want %d", got, exp)
		}
	}
	// No trailing slash on base: the URL still joins with a single slash.
	summary2 := approvalEventSummary(99, "task-1", "mainagent", "Bash", "r", "https://artex.example.com", exp, tok)
	if strings.Contains(summary2, "example.com//approval-quick") {
		t.Fatalf("double slash in link: %q", summary2)
	}
	// Without a public base URL there are no links at all.
	plain := approvalEventSummary(99, "task-1", "mainagent", "Bash", "r", "", exp, tok)
	if strings.Contains(plain, "approval-quick") {
		t.Fatalf("links emitted without base URL: %q", plain)
	}
}

func itoa64(n int64) string {
	b, _ := json.Marshal(n)
	return string(b)
}

func TestNotifierItemForApprovalEvent(t *testing.T) {
	n := &Notifier{pg: &db.DB{}}
	snap := notify.Snapshot{
		Kind:    notify.EventApprovalPending,
		TaskID:  1,
		Name:    "Action pending approval (pending #5)",
		Summary: "Task 1 / main call to Bash blocked: rm -rf",
	}
	item, err := n.itemFor(context.Background(), snap, "https://artex.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if item.Kind != notify.EventApprovalPending {
		t.Fatalf("Kind = %q, want %q", item.Kind, notify.EventApprovalPending)
	}
	if item.DetailURL != "" {
		t.Fatalf("approval event must not get a finding detail link: %q", item.DetailURL)
	}
	if item.Title() != "⏸ Approval required" {
		t.Fatalf("Title = %q", item.Title())
	}
}

func TestNotifierItemForFindingEvent(t *testing.T) {
	n := &Notifier{pg: &db.DB{}}
	snap := notify.Snapshot{Kind: "finding_created", FindingID: 12, Name: "SQLi", Severity: "high"}
	item, err := n.itemFor(context.Background(), snap, "https://artex.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if item.Kind != "finding_created" {
		t.Fatalf("Kind = %q", item.Kind)
	}
	if want := "https://artex.example.com/function/findings/detail?id=12"; item.DetailURL != want {
		t.Fatalf("DetailURL = %q, want %q", item.DetailURL, want)
	}
}
