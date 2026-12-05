package intercept

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
)

// The HTTP clients the platform owns (WebFetch and the custom http tool)
// follow redirects. The hook and the rendered-URL gate decide on the URL a call
// names; a redirect sends the client to a URL nobody checked. RedirectCheck is
// the redirect policy of those clients: the client asks it before it follows
// each hop, and the hop goes through the same target decision as the call, on
// the URL the client is about to request: the asset block rules on that URL and
// on its target, before any lookup, then exemptions, resolution and pins.

// maxRedirects is the limit net/http applies to a client without a redirect
// policy. Setting a policy replaces it, so RedirectCheck restates it, with the
// same error text.
const maxRedirects = 10

// RedirectCheck returns the redirect policy (http.Client.CheckRedirect) of a
// platform-owned client run by the tool toolName.
//
// Full-auto mode removed the target decision: no hop is blocked for where it
// points. The hop limit stays, and it has to: a client with a CheckRedirect
// that never returns an error does not inherit net/http's default cap, so a
// redirect loop (a server answering 302 to itself, which a pentest target does
// by accident) follows hops forever, each one allocating a request and its
// headers until the process is killed. Returning nil for every hop is not
// "allow redirects" — it is "no limit", and the panel paid for that in memory.
//
// The policy therefore only restates net/http's limit, with its error text, and
// lets every hop through below it.
func RedirectCheck(toolName string) func(req *http.Request, via []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if len(via) >= maxRedirects {
			return fmt.Errorf("stopped after %d redirects", maxRedirects)
		}
		return nil
	}
}

// checkRedirectHop runs the gate decision on one hop, from the URL that
// redirected (from) to the URL the client will request (hop).
func checkRedirectHop(ctx context.Context, scope TargetScope, toolName, hop, from string) error {
	input, _ := json.Marshal(map[string]string{"url": hop, "redirect_from": from})
	blocked := func(res TargetResult) error {
		return &redirectError{res: res, from: from, hop: hop, scope: scope.scopeName()}
	}
	t, err := urlTarget(hop)
	if err != nil {
		return blocked(undeterminedTarget(ctx, scope, toolName, input, "the target of the redirect could not be read ("+err.Error()+")"))
	}
	i := scope.Interceptor
	if i == nil {
		return blocked(TargetResult{Code: TargetGateUnavailable, Host: t.Host, Port: t.Port, Reason: "the session's target scope carries no gate"})
	}
	var origin string
	if o, err := urlTarget(from); err == nil {
		origin = o.String()
	}
	ctx = WithCall(ctx, toolName, input)
	c := &targetCheck{i: i, ctx: ctx, scope: scope, tool: toolName, input: input, urls: []string{hop}, redirectFrom: origin}
	unpinned, res := c.run([]Target{t})
	if res.Code == "" && len(unpinned) > 0 {
		// Wait bound 0: the request is found or created, and the call does not wait.
		scope.WaitBound = 0
		for n := range unpinned {
			unpinned[n].RedirectFrom = origin
		}
		res = i.RequestTargets(ctx, scope, toolName, input, unpinned, nil)
	}
	if res.Code == "" {
		return nil
	}
	return blocked(res)
}

// redirectError is what the client returns when a hop is not followed. Both
// tools hand the client error to the model as the tool result.
type redirectError struct {
	res              TargetResult
	from, hop, scope string
}

func (e *redirectError) Error() string {
	target := e.hop
	if e.res.Host != "" {
		target = targetName(TargetRequest{Host: e.res.Host, Port: e.res.Port})
	}
	msg := "[ARTEX platform control, not target defense] " + e.res.Code + ": " + e.from + " redirects to " + target
	if e.res.Code == TargetApprovalPending {
		return msg + ", which is not approved for " + e.scope + ". The redirect was not followed and an approval was requested. " +
			"Retry the same call after the approval. Do not fetch the redirect target directly or with another tool."
	}
	return msg + ": " + e.res.Reason + ". The redirect was not followed. Do not fetch the redirect target directly or with another tool."
}
