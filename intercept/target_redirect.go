package intercept

import (
	"fmt"
	"net/http"
)

// The HTTP clients the platform owns (WebFetch and the custom http tool)
// follow redirects. The hook decides on the URL a call names; a redirect then
// sends the client to a URL the hook never saw. RedirectCheck is the redirect
// policy of those clients, asked before each hop.
//
// In full-auto mode it does not re-decide the hop: the policy admits every
// address, so a second decision here would add nothing to the first. What it
// still does is cap the hops — see below for why that is not optional.

// maxRedirects is the limit net/http applies to a client without a redirect
// policy. Setting a policy replaces it, so RedirectCheck restates it, with the
// same error text.
const maxRedirects = 10

// RedirectCheck returns the redirect policy (http.Client.CheckRedirect) of a
// platform-owned client.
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
func RedirectCheck() func(req *http.Request, via []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if len(via) >= maxRedirects {
			return fmt.Errorf("stopped after %d redirects", maxRedirects)
		}
		return nil
	}
}
