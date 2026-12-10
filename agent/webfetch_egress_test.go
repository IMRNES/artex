package agent

import (
	"encoding/json"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/intercept"
	actool "github.com/Autumn-27/norma/tool"
)

// pinNoiseOff runs t with the off noise profile, whatever ARTEX_NOISE_PROFILE says.
func pinNoiseOff(t *testing.T) {
	old := egressGovernor
	egressGovernor = func() *egress.Governor { return egress.New(egress.Profile{Name: "off"}) }
	t.Cleanup(func() { egressGovernor = old })
}

// Under a profile, two WebFetch calls on the same URL in one task both run the
// tool and its redirect gate: WebFetch results are never cached.
func TestWebFetchProfileDoesNotCache(t *testing.T) {
	pair := newRedirectPair(t)
	var checks atomic.Int64
	inner := actool.NewWebFetch(actool.WebFetchConfig{CheckRedirect: func(*http.Request, []*http.Request) error {
		checks.Add(1)
		return nil
	}})
	balanced := egress.New(egress.Profiles["balanced"])
	old := egressGovernor
	egressGovernor = func() *egress.Governor { return balanced }
	t.Cleanup(func() { egressGovernor = old })
	tool := governedFetch{inner}
	ctx := intercept.WithTargetScope(t.Context(), intercept.TargetScope{TaskID: "7"})
	for range 2 {
		res, err := tool.Call(ctx, json.RawMessage(fetchInputJSON(pair.start)), &actool.ToolContext{})
		if err != nil || res.IsError {
			t.Fatalf("WebFetch: err=%v result=%q", err, res.Flatten())
		}
	}
	if checks.Load() != 2 || pair.startHits.Load() != 2 || pair.finalHits.Load() != 2 {
		t.Fatalf("redirect checks %d, start hits %d, final hits %d; want 2 each (no cache hit)",
			checks.Load(), pair.startHits.Load(), pair.finalHits.Load())
	}
}

// The factory's WebFetch is the governed one: under a profile, every call it
// builds is paced by the governor. This is the wiring the audit found missing —
// withWebFetch appended the plain tool, so the profile had no effect on it.
func TestWebFetchFactoryIsGoverned(t *testing.T) {
	pair := newRedirectPair(t)
	balanced := egress.New(egress.Profiles["balanced"])
	old := egressGovernor
	egressGovernor = func() *egress.Governor { return balanced }
	t.Cleanup(func() { egressGovernor = old })

	tools := withWebFetch(t.Context(), nil, "", "")
	if len(tools) != 1 {
		t.Fatalf("withWebFetch built %d tools", len(tools))
	}
	if _, ok := tools[0].(governedFetch); !ok {
		t.Fatalf("withWebFetch built %T; the egress governor cannot pace it", tools[0])
	}
	if got := NewWebFetchTool(t.Context(), "", ""); got == nil {
		t.Fatal("NewWebFetchTool built no tool")
	} else if _, ok := got.(governedFetch); !ok {
		t.Fatalf("NewWebFetchTool built %T; the egress governor cannot pace it", got)
	}

	// The governor's own state moves when the tool runs: a token is taken from
	// the host's bucket.
	res, err := tools[0].Call(t.Context(), json.RawMessage(fetchInputJSON(pair.start)), &actool.ToolContext{})
	if err != nil || res.IsError {
		t.Fatalf("WebFetch: err=%v result=%q", err, res.Flatten())
	}
	var sent int
	for _, h := range balanced.Snapshot() {
		sent += h.RPM
	}
	if sent != 1 {
		t.Fatalf("the governor recorded %d send(s), want 1: %+v", sent, balanced.Snapshot())
	}
}
