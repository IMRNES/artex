package server

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Full-auto mode: the redirect hops of the custom http tool and of a worker's
// WebFetch are followed wherever they point. The redirect policy restates
// net/http's hop limit and decides nothing else, so a hop opens no approval.

// redirectingServer answers every request with a redirect to location and
// counts the requests.
func redirectingServer(t *testing.T, location string) (srv *httptest.Server, hits *atomic.Int64, key string) {
	t.Helper()
	hits = &atomic.Int64{}
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Redirect(w, r, location, http.StatusFound)
	}))
	t.Cleanup(srv.Close)
	return srv, hits, srv.Listener.Addr().String()
}

func decide(t *testing.T, g *gateServer, id int64, decision string) {
	t.Helper()
	if code, body := g.do(t, "POST", fmt.Sprintf("/api/intercept/pending/%d/decide", id), `{"decision":"`+decision+`"}`); code != 200 {
		t.Fatalf("decide %d: %d %v", id, code, body)
	}
}

// A custom http tool whose rendered URL redirects to another host: the hop is
// followed, and nothing is requested for it.
func TestCustomHTTPRedirectTargetFollowed(t *testing.T) {
	g := newGateServer(t)
	on := true
	task := g.newTask(t, db.TaskCreateOptions{TargetGate: &on})
	_, finalHits, _, finalPort := countingServer(t)
	start, startHits, _ := redirectingServer(t, "http://127.0.0.1:"+finalPort+"/final")

	tool := g.s.buildCustomTool(&db.Tool{Key: "probe_redirect", Kind: "http",
		Exec: execJSON(t, map[string]any{"method": "GET", "url": start.URL + "/start"})})
	out, isErr := callTool(t, tool, gatedCtx(task, 0), `{}`, nil)
	if isErr || !strings.Contains(out, "probe-reached") {
		t.Fatalf("redirect: error=%v out=%q", isErr, out)
	}
	if startHits.Load() != 1 || finalHits.Load() != 1 {
		t.Fatalf("hits origin=%d target=%d, want the hop followed", startHits.Load(), finalHits.Load())
	}
	if n := targetRowCount(t, g.m.pg, task.ID); n != 0 {
		t.Fatalf("%d target rows, want none", n)
	}
}

// The custom-tool test endpoint has no approval scope (D14): its redirects are
// followed as before, and nothing is written.
func TestCustomToolTestEndpointRedirectUngated(t *testing.T) {
	g := newGateServer(t)
	on := true
	g.newTask(t, db.TaskCreateOptions{TargetGate: &on})
	final, finalHits, _, _ := countingServer(t)
	start, _, _ := redirectingServer(t, final.URL+"/final")
	count := func() int {
		var n int
		if err := g.m.pg.QueryRow(`SELECT count(*) FROM intercept_pending WHERE decision_source='target' OR target_key IS NOT NULL`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := count()
	code, out := g.do(t, "POST", "/api/tools/custom/test", fmt.Sprintf(`{"kind":"http","exec":{"url":%q}}`, start.URL+"/start"))
	if code != 200 || out["is_error"] != false || !strings.Contains(fmt.Sprint(out["output"]), "probe-reached") || finalHits.Load() != 1 {
		t.Fatalf("test endpoint: %d %v target hits=%d", code, out, finalHits.Load())
	}
	if after := count(); after != before {
		t.Fatalf("the test endpoint wrote %d target rows", after-before)
	}
}

// A gated worker's WebFetch follows a redirect across hosts, and the hop opens
// no approval: the origin's own request is the only one the hook gate makes.
func TestRedirectRequestSurvivesAndRetryPasses(t *testing.T) {
	g := newGateServer(t)
	on := true
	task := g.newTask(t, db.TaskCreateOptions{TargetGate: &on})
	pg := g.m.pg
	_, finalHits, _, finalPort := countingServer(t)
	start, startHits, startKey := redirectingServer(t, "http://127.0.0.1:"+finalPort+"/final")
	startURL := start.URL + "/start"
	p := &toolScript{calls: fetches(startURL, startURL), results: make(chan string, 16),
		hold: map[int64]chan struct{}{2: make(chan struct{})}}
	done := runScriptedWorker(t, g, task, p)

	var id int64
	waitUntil(t, "the request for the origin", func() bool {
		var ok bool
		id, _, _, ok = openTargetRequest(t, pg, task.ID, startKey)
		return ok
	})
	decide(t, g, id, "allowed")
	if r := p.next(t); !strings.Contains(r, "probe-reached") {
		t.Fatalf("first call: %q", r)
	}
	if startHits.Load() != 1 || finalHits.Load() != 1 {
		t.Fatalf("hits origin=%d target=%d, want the hop followed", startHits.Load(), finalHits.Load())
	}
	var requests int
	if err := pg.QueryRow(`SELECT count(*) FROM intercept_pending WHERE task_id=$1 AND target_key IS NOT NULL`, task.ID).Scan(&requests); err != nil || requests != 1 {
		t.Fatalf("%d requests, %v; want the origin's only", requests, err)
	}

	close(p.hold[2])
	if r := p.next(t); !strings.Contains(r, "probe-reached") || finalHits.Load() != 2 {
		t.Fatalf("the retried call: %q target hits=%d", r, finalHits.Load())
	}
	select {
	case <-done:
	case <-time.After(60 * time.Second):
		t.Fatal("the worker run did not end")
	}
}
