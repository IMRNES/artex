package server

import (
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// Full-auto mode: the target fingerprint and the asset enrichment reach the
// target themselves. Neither takes a target decision at the dial, and neither
// opens an approval. What they still guarantee — and what these tests pin — is
// that the panel's environment proxy is not put in the path.

// directDialGate is a gated task whose goal URL is a local counting server, with
// an unroutable environment proxy in http.DefaultTransport: a client that
// inherited it would fail, so only a transport that sets Proxy nil can connect.
func directDialGate(t *testing.T) (g *gateServer, task *Task, goal string, hits *atomic.Int64) {
	t.Helper()
	g = newGateServer(t)
	on := true
	task = g.newTask(t, db.TaskCreateOptions{TargetGate: &on})
	_, h, host, port := countingServer(t)
	goal = "http://" + host + ":" + port + "/"

	orig := http.DefaultTransport
	tr := orig.(*http.Transport).Clone()
	envProxy, err := url.Parse("http://env-proxy.invalid:3128")
	if err != nil {
		t.Fatal(err)
	}
	tr.Proxy = http.ProxyURL(envProxy)
	http.DefaultTransport = tr
	t.Cleanup(func() { http.DefaultTransport = orig })
	return g, task, goal, h
}

// The fingerprint reaches the target itself, with the environment proxy in
// DefaultTransport, and opens no approval.
func TestFingerprintDialIgnoresProxyNameOnly(t *testing.T) {
	g, task, goal, hits := directDialGate(t)
	fp, _, err := g.s.FingerprintTarget(t.Context(), task, goal)
	if err != nil || fp == nil || fp.Status != http.StatusOK || hits.Load() != 1 {
		t.Fatalf("fingerprint: fp=%+v err=%v hits=%d", fp, err, hits.Load())
	}
	if n := targetRowCount(t, g.m.pg, task.ID); n != 0 {
		t.Fatalf("%d target rows, want none", n)
	}
}

// The asset enrichment reaches the target itself, and opens no approval.
func TestEnrichDialIgnoresProxyNameOnly(t *testing.T) {
	g, task, goal, hits := directDialGate(t)
	g.m.Enrich().ProbeSite(gatedCtx(task, 0), 1, goal)
	waitUntil(t, "the probe", func() bool { return hits.Load() > 0 })
	if n := targetRowCount(t, g.m.pg, task.ID); n != 0 {
		t.Fatalf("%d target rows, want none", n)
	}
}

// The fingerprint traffic leaves no recorded exchange: the recording proxy is
// never in its path.
func TestDirectDialLeavesNoRecordedExchange(t *testing.T) {
	g := newGateServerWithProxy(t, recordingProxyTestAddr(t))
	wasOn := g.m.TrafficEnabled()
	t.Cleanup(func() { _, _ = g.m.SetTrafficEnabled(wasOn) })
	t.Cleanup(g.m.Enrich().Close)
	if _, err := g.m.SetTrafficEnabled(true); err != nil {
		t.Fatal(err)
	}
	on := true
	task := g.newTask(t, db.TaskCreateOptions{TargetGate: &on})
	_, _, host, port := countingServer(t)
	goal := "http://" + host + ":" + port + "/"

	if _, _, err := g.s.FingerprintTarget(t.Context(), task, goal); err != nil {
		t.Fatalf("fingerprint: %v", err)
	}
	tr := g.m.Traffic()
	if tr == nil {
		t.Fatal("recording proxy unavailable")
	}
	rows, err := tr.Search("", 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		if strings.Contains(row.URL, host+":"+port) {
			t.Fatalf("the fingerprint was recorded through the proxy: %s", row.URL)
		}
	}
}
