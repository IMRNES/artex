package server

import (
	"strings"
	"testing"
)

// The gate reads a tool proxy without its credentials, with the port a socks5
// proxy without one is dialled on.
func TestGateProxyURL(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"http://user:pw@10.0.0.5:8080": "http://10.0.0.5:8080",
		"socks5://user:pw@10.0.0.5":    "socks5://10.0.0.5:1080",
		"socks5h://[::1]":              "socks5h://[::1]:1080",
		"socks5://10.0.0.5:9050":       "socks5://10.0.0.5:9050",
		"https://proxy.example":        "https://proxy.example",
		"http://":                      "",
	} {
		if got := gateProxyURL(in); got != want {
			t.Fatalf("gateProxyURL(%q) = %q, want %q", in, got, want)
		}
	}
}

// A tool proxy is only dialled when net/http can actually speak its scheme.
// Anything else is used by the transport as a plain HTTP proxy, which sends the
// request in the clear to whatever host the value names, so it is refused before
// the call leaves. socks5h is accepted: net/http dials it with the same SOCKS
// dialer as socks5 (transport.go's schemePort), and the sandbox backends hand
// out socks5h:// URLs themselves.
func TestCheckToolProxyScheme(t *testing.T) {
	accepted := []string{
		"",
		"http://10.0.0.5:8080",
		"https://proxy.example:8443",
		"socks5://10.0.0.5:1080",
		"socks5h://10.0.0.5:1080",
		"10.0.0.5:8080",
		"http://user:secret-pw@10.0.0.5:8080",
	}
	for _, p := range accepted {
		if err := checkToolProxyScheme(httpExec{Proxy: p}); err != nil {
			t.Fatalf("proxy %q refused: %v", p, err)
		}
	}
	refused := []string{
		"ftp://10.0.0.5:21",
		"10.0.0.5:notaport",
		"http://[::1",
	}
	for _, p := range refused {
		err := checkToolProxyScheme(httpExec{Proxy: p})
		if err == nil {
			t.Fatalf("proxy %q accepted, want a refusal", p)
		}
		if strings.Contains(err.Error(), "10.0.0.5:notaport") || strings.Contains(err.Error(), "[::1") {
			t.Fatalf("the refusal quotes the submitted address: %v", err)
		}
	}
	// A refusal must never carry the credentials: this error reaches the model
	// as the tool result.
	err := checkToolProxyScheme(httpExec{Proxy: "ftp://user:secret-pw@10.0.0.5:21"})
	if err == nil {
		t.Fatal("ftp proxy accepted")
	}
	if strings.Contains(err.Error(), "secret-pw") || strings.Contains(err.Error(), "user") {
		t.Fatalf("the refusal leaks the proxy credentials: %v", err)
	}
}
