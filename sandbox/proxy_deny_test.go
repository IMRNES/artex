package sandbox

import (
	"errors"
	"strings"
	"testing"
)

// denyReason is what a worker actually sees when the proxy refuses a tunnel: the
// CONNECT client reports only the status, so the header is the sole channel for
// the reason. It has to survive an error string that contains anything.
func TestDenyReasonIsAValidHeaderValue(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want string
	}{
		{
			name: "scope denial survives verbatim",
			err:  errors.New(`egress denied: domain "x.example" is not in task scope`),
			want: `egress denied: domain "x.example" is not in task scope`,
		},
		{
			// A newline would end the header and let the rest of the message
			// inject a header of its own, which is why this is sanitized rather
			// than passed through.
			name: "newlines collapse to spaces",
			err:  errors.New("denied\r\nX-Injected: 1"),
			want: "denied  X-Injected: 1",
		},
		{
			name: "non-ascii is dropped",
			err:  errors.New("denied: 域名"),
			want: "denied: ",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := egressDenyHeader(tc.err)
			if got != tc.want {
				t.Fatalf("denyReason = %q, want %q", got, tc.want)
			}
			if strings.ContainsAny(got, "\r\n") {
				t.Fatalf("denyReason kept a line break: %q", got)
			}
			for _, r := range got {
				if r < 0x20 || r > 0x7e {
					t.Fatalf("denyReason kept non-printable %q in %q", r, got)
				}
			}
		})
	}
}

func TestDenyReasonTruncates(t *testing.T) {
	got := egressDenyHeader(errors.New(strings.Repeat("a", 1000)))
	if len(got) != 300 {
		t.Fatalf("len = %d, want 300", len(got))
	}
}
