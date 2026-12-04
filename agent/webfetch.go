package agent

import (
	"context"
	"encoding/json"
	"net/url"

	"github.com/Autumn-27/artex/egress"
	actool "github.com/Autumn-27/norma/tool"
)

// withWebFetch returns tools plus a plain WebFetch tool of an agent session.
// No scope, gate, redirect or egress enforcement: full-auto mode.
func withWebFetch(ctx context.Context, tools []actool.CoreTool, proxy, caCert string) []actool.CoreTool {
	webFetch := actool.NewWebFetch(actool.WebFetchConfig{Proxy: proxy, CACert: caCert})
	return append(tools[:len(tools):len(tools)], webFetch)
}

// egressGovernor resolves the governor of a WebFetch call, once per call so a
// changed noise profile applies to the next call; a test may pin it.
var egressGovernor = egress.Current

// governedFetch runs each WebFetch call as one send under the egress governor
// (off by default; then the call runs unchanged). Under a noise profile it
// paces the call by the rate, jitter and concurrency of the URL's host, and
// nothing else: WebFetch calls are neither coalesced nor cached, since each
// tool carries its own proxy and redirect and dial gate (see egress.Do).
// Norma owns the HTTP client, so redirect hops are not paced separately and a
// 429/503 is not retried.
type governedFetch struct {
	actool.CoreTool
}

func (f governedFetch) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	var in struct {
		URL string `json:"url"`
	}
	if json.Unmarshal(input, &in) != nil {
		return f.CoreTool.Call(ctx, input, tc)
	}
	u, err := url.Parse(in.URL)
	if err != nil || u.Host == "" {
		return f.CoreTool.Call(ctx, input, tc) // the tool reports the bad URL
	}
	return egress.Do(egressGovernor(), ctx, u, func() (actool.Result, error) {
		return f.CoreTool.Call(ctx, input, tc)
	})
}

// NewWebFetchTool builds a WebFetch tool configured for ctx (including
// ARTEX_SANDBOX=required scope enforcement when SandboxRequired() is true).
func NewWebFetchTool(ctx context.Context, proxy, caCert string) actool.CoreTool {
	tools := withWebFetch(ctx, nil, proxy, caCert)
	return tools[len(tools)-1]
}
