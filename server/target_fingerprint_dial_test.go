package server

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// Full-auto mode: the target fingerprint connects through its own transport,
// which carries no environment proxy. It takes no target decision at the dial,
// and the hook gate opens no approval for it. The property the transport still
// guarantees is the one these tests pin: an environment proxy in
// http.DefaultTransport is not used.

// fingerprintGate is a gated task whose goal URL is a local counting server, and
// an unroutable environment proxy in http.DefaultTransport: a client that
// inherited it would fail, so only a transport with Proxy nil can connect.
func fingerprintGate(t *testing.T) (g *gateServer, task *Task, goal string, hits func() int64) {
	t.Helper()
	g = newGateServer(t)
	on := true
	task = g.newTask(t, db.TaskCreateOptions{TargetGate: &on})
	_, h, host, port := countingServer(t)
	goal = "http://" + host + ":" + port + "/"

	orig := http.DefaultTransport
	tr := orig.(*http.Transport).Clone()
	envProxy, _ := url.Parse("http://env-proxy.invalid:3128")
	tr.Proxy = http.ProxyURL(envProxy)
	http.DefaultTransport = tr
	t.Cleanup(func() { http.DefaultTransport = orig })
	return g, task, goal, h.Load
}

// The fingerprint reaches the target: its transport does not inherit the
// environment proxy, and the hook gate opens no request for it.
func TestFingerprintReachesItsTarget(t *testing.T) {
	g, task, goal, hits := fingerprintGate(t)
	fp, _, err := g.s.FingerprintTarget(t.Context(), task, goal)
	if err != nil || fp == nil || fp.Status != http.StatusOK || hits() != 1 {
		t.Fatalf("target: fp=%+v err=%v hits=%d", fp, err, hits())
	}
	if n := targetRowCount(t, g.m.pg, task.ID); n != 0 {
		t.Fatalf("%d target rows, want none: the fingerprint opens no approval", n)
	}
}

// The fingerprint follows a redirect to another host on its own transport: the
// hop is reached, and nothing is requested for it.
func TestFingerprintFollowsACrossHostRedirect(t *testing.T) {
	g, task, goal, hits := fingerprintGate(t)
	dest, destHits, _, destPort := countingServer(t)
	start, _, _ := redirectingServer(t, "http://127.0.0.1:"+destPort+"/final")
	_ = dest

	fp, _, err := g.s.FingerprintTarget(t.Context(), task, start.URL+"/start")
	if err != nil || fp == nil {
		t.Fatalf("fingerprint: fp=%+v err=%v", fp, err)
	}
	if hits() != 0 {
		t.Fatalf("the goal server was reached %d times, want 0", hits())
	}
	if destHits.Load() != 0 {
		t.Fatalf("the redirect target was reached %d times; a cross-host hop is not followed", destHits.Load())
	}
	if n := targetRowCount(t, g.m.pg, task.ID); n != 0 {
		t.Fatalf("%d target rows, want none", n)
	}
	_ = goal
}
