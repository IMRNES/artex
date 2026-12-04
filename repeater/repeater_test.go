package repeater

import "testing"

func TestDefaultOptions(t *testing.T) {
	opts := DefaultOptions()
	if !opts.FollowRedirect {
		t.Fatal("expected FollowRedirect true")
	}
	if opts.MaxBodyKB != 1024 {
		t.Fatalf("MaxBodyKB = %d, want 1024", opts.MaxBodyKB)
	}
	if opts.TimeoutSec != 30 {
		t.Fatalf("TimeoutSec = %d, want 30", opts.TimeoutSec)
	}
}

func TestNormalizeRaw(t *testing.T) {
	in := "\n\r\nGET / HTTP/1.1\nHost: example.com\r\nUser-Agent: test\n\nbody"
	want := "GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: test\r\n\r\nbody"
	if got := NormalizeRaw(in); got != want {
		t.Fatalf("NormalizeRaw() = %q, want %q", got, want)
	}
}

func TestTarget(t *testing.T) {
	cases := []struct {
		name       string
		raw        string
		forceHTTPS bool
		wantScheme string
		wantHost   string
		wantPort   int
		wantErr    bool
	}{
		{
			name:       "http default port",
			raw:        "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
			wantScheme: "http",
			wantHost:   "example.com",
			wantPort:   80,
		},
		{
			name:       "custom port",
			raw:        "GET / HTTP/1.1\r\nHost: example.com:8080\r\n\r\n",
			wantScheme: "http",
			wantHost:   "example.com",
			wantPort:   8080,
		},
		{
			name:       "force https",
			raw:        "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
			forceHTTPS: true,
			wantScheme: "https",
			wantHost:   "example.com",
			wantPort:   443,
		},
		{
			name:       "absolute https request line",
			raw:        "GET https://example.com/path HTTP/1.1\r\nHost: example.com\r\n\r\n",
			wantScheme: "https",
			wantHost:   "example.com",
			wantPort:   443,
		},
		{
			name:    "invalid request line",
			raw:     "INVALID\r\nHost: example.com\r\n\r\n",
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			scheme, host, port, err := Target(tc.raw, tc.forceHTTPS)
			if tc.wantErr {
				if err == nil {
					t.Fatal("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if scheme != tc.wantScheme || host != tc.wantHost || port != tc.wantPort {
				t.Fatalf("Target() = (%q, %q, %d), want (%q, %q, %d)", scheme, host, port, tc.wantScheme, tc.wantHost, tc.wantPort)
			}
		})
	}
}
