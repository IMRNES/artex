package memclient

import (
	"strings"
	"testing"
)

// A live credential that survives redaction is written to a shared bank and
// stays there. These are the shapes a scanner actually reports — the generic
// assignment rule alone missed half of them.
func TestRedactRemovesReportedCredentials(t *testing.T) {
	cases := map[string]string{
		"bare token":       "the API answered token=abcd1234efgh and moved on",
		"refresh token":    `{"refresh_token":"9f8e7d6c5b4a3210"}`,
		"id token":         "id_token=eyJhbGciOi.payload.sig",
		"session id":       "Set-Cookie: session_id=s3cr3tsessionvalue",
		"session key":      "session_key: 0123456789abcdef",
		"cookie header":    "Cookie: PHPSESSID=abcdef1234567890; csrftoken=zzzz",
		"set-cookie":       "Set-Cookie: auth=abcdef1234567890; Path=/",
		"authorization":    "Authorization: Basic YWRtaW46aHVudGVyMg==",
		"api key":          "x-api-key: sk-live-abcdefghijkl",
		"password":         "password=Hunter2hunter2",
		"url userinfo":     "connected to https://admin:passw0rd@internal.example.test/",
		"github token":     "leaked ghp_0123456789abcdefghijklmnopqrstuvwxyz",
		"aws access key":   "key AKIAIOSFODNN7EXAMPLE here",
		"private key":      "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----",
		"jwt":              "bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdefghijklmnopqrst",
		"stripe":           "sk_live_abcdefghijklmnop1234",
		"slack":            "xoxb-1234567890-abcdefghij",
		"google api key":   "AIzaSyA1234567890abcdefghijklmnopqrstuv",
		"gitlab token":     "glpat-abcdefghijklmnopqrst",
		"aws secret":       "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
		"basic in curl":    "curl -H 'Authorization: Basic dXNlcjpwYXNz' https://x",
		"nested cookie":    "Cookie: a=1; token=abcdef1234567890",
		"query token":      "https://x.test/cb?access_token=abcdef1234567890&state=1",
		"bearer header":    "Authorization: Bearer abcdef1234567890abcdef",
		"proxy auth":       "Proxy-Authorization: Basic dXNlcjpwYXNz",
		"mysql dsn":        "dsn: mysql://root:rootpass@127.0.0.1:3306/db",
		"postgres dsn":     "postgres://artex:sup3rs3cret@127.0.0.1/artex",
		"apikey no sep":    "apikey=abcdef1234567890",
		"client secret":    "client_secret: abcdef1234567890",
		"secret key":       "secret_key=abcdef1234567890",
		"passwd":           "passwd: hunter2hunter2",
		"pwd":              "pwd=abcdef123456",
		"aws session":      "ASIAIOSFODNN7EXAMPLE",
		"private ec key":   "-----BEGIN EC PRIVATE KEY-----\nMHcC\n-----END EC PRIVATE KEY-----",
		"cookie in header": "set-cookie: JSESSIONID=0123456789ABCDEF; HttpOnly",
	}
	for name, in := range cases {
		out := Redact(in)
		if !strings.Contains(out, redactionMarker) {
			t.Errorf("%s: no redaction marker, credential survived: %q", name, out)
		}
	}
}

// Redaction must not eat the sentence around the secret: a memory that reads
// "the login form accepted [REDACTED:assigned_secret]" is still useful, one that
// reads "[REDACTED:assigned_secret]" is not.
func TestRedactKeepsSurroundingText(t *testing.T) {
	in := "The login form returned 200 for admin with password=Hunter2hunter2 and set a cookie."
	out := Redact(in)
	for _, want := range []string{"The login form returned 200 for admin", "and set a cookie"} {
		if !strings.Contains(out, want) {
			t.Errorf("redaction dropped %q: %q", want, out)
		}
	}
	if strings.Contains(out, "Hunter2hunter2") {
		t.Errorf("password survived: %q", out)
	}
}

// Ordinary text must not be mangled: a false positive turns a useful memory into
// an unreadable one.
func TestRedactLeavesOrdinaryTextAlone(t *testing.T) {
	for _, in := range []string{
		"The admin panel exposes /api/v1/users and returns 200 without a session.",
		"nmap found 22/tcp open ssh OpenSSH 8.9 and 443/tcp open https nginx 1.25",
		"the token endpoint is /oauth/token and requires a client certificate",
		"the session cookie is HttpOnly and Secure, no value captured",
		"status 302 to /login?next=%2Fadmin",
		"nginx/1.25.3 was fingerprinted from the Server header",
	} {
		if out := Redact(in); out != in {
			t.Errorf("ordinary text changed:\n in: %q\nout: %q", in, out)
		}
	}
}
