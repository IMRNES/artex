package enrich

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
)

// The review on ac3bcc2 asked for a matrix test covering, among other forms,
// "enrich.sandboxClient": the real call site (sandboxClient's DialContext,
// enrich/enrich.go) with whatever net.SplitHostPort hands it -- unmodified,
// including the exact whitespace the review's case 2 showed
// (" example.com :443"). Full-auto mode gave that dialer no intercept gate to
// call (enrich/enrich.go: the policy resolves the name and the connection goes
// straight to the address it allowed), so this test confirms the real
// integration point still resolves and completes a request for every one of
// those forms, with no database involved. Before f69ede45 the same call site
// also recorded the sandbox identity and dialled through intercept's pinned
// base dialer, which is what the assertions here used to watch; the conflict
// test for that path still lives in the intercept package
// (TestSandboxIdentityCanonicalizesHostForms and its neighbors).
func TestSandboxClientHandlesReviewedHostForms(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	_, portStr, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}

	// Double-trailing-dot and IDN forms are left to the intercept-package
	// matrix: sandbox/policy.go's own domain-scope match only trims one
	// trailing dot and compares raw spelling rather than punycode.
	for _, tc := range []struct {
		name string
		host string // as it would arrive after net.SplitHostPort(addr)
	}{
		{"plain", "example.com"},
		{"whitespace padded (review case 2)", " example.com "},
		{"trailing dot", "example.com."},
		{"mixed case", "Example.COM"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hits.Store(0)
			policy, err := sandbox.NewEgressPolicy("t1", []string{"example.com"}, []string{"127.0.0.1/32"}, nil)
			if err != nil {
				t.Fatal(err)
			}
			policy.Resolver = func(context.Context, string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
			}

			// A real request through the client, not a direct DialContext call:
			// sandboxClient wraps its *http.Transport in the egress noise-profile
			// transport, so going through Client.Do exercises exactly what
			// enrich's probe path (buildClient/sandboxClient callers) does. The
			// Host is set directly on the URL (bypassing url.Parse's own
			// hostname handling) so the exact whitespace/dots/case the review's
			// cases describe reach net.SplitHostPort inside sandboxClient
			// unchanged, the same as net/http would hand them to any dialer.
			req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://placeholder/", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.URL.Host = net.JoinHostPort(tc.host, strconv.Itoa(port))
			resp, err := sandboxClient(policy).Do(req)
			if err != nil {
				t.Fatalf("request to %q: %v", tc.host, err)
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if string(body) != "ok" || hits.Load() != 1 {
				t.Fatalf("request to %q: body=%q hits=%d, want the resolved loopback server reached once", tc.host, body, hits.Load())
			}
		})
	}
}

// The sandbox egress policy resolves the name and sandboxClient dials the
// address ResolveAndCheck returned, not a second lookup: a resolver that would
// answer a different address for the same name on its next call cannot redirect
// the connection. Full-auto mode no longer refuses a private resolved address
// (f69ede45: sandbox/policy.go admits every address and leaves the decision to
// the target gate), so the property left to pin here is which address is
// dialled -- before f69ede45 this test watched intercept's base dialer to prove
// the refused address was never reached.
func TestSandboxClientPinsResolvedAddressAgainstRebind(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	_, portStr, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}

	policy, err := sandbox.NewEgressPolicy("t1", []string{"example.com"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	var lookups atomic.Int32
	policy.Resolver = func(context.Context, string) ([]netip.Addr, error) {
		if lookups.Add(1) == 1 {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("127.0.0.9")}, nil
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://placeholder/", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.URL.Host = net.JoinHostPort("example.com", strconv.Itoa(port))
	resp, err := sandboxClient(policy).Do(req)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "ok" {
		t.Fatalf("dialled an address other than the resolved 127.0.0.1: body=%q", body)
	}
	if n := lookups.Load(); n != 1 {
		t.Fatalf("%d lookups, want 1: the address the policy resolved is the one dialled", n)
	}
}
