package intercept

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// The declared forms of a call decide first: the URL block rules on the URLs
// the call writes, then the block rules on every name, IP literal and range as
// written. Nothing is resolved before that, so a hit costs no lookup.

func TestExtractDeclaredURLs(t *testing.T) {
	raw := func(v any) []byte {
		b, _ := json.Marshal(v)
		return b
	}
	for _, c := range []struct {
		name  string
		tool  string
		input []byte
		want  []string
	}{
		{"WebFetch", "WebFetch", raw(map[string]string{"url": " https://app.example.com/admin?x=1 "}), []string{"https://app.example.com/admin?x=1"}},
		{"WebFetch without a target", "WebFetch", raw(map[string]string{"url": "http:///path"}), nil},
		{"Bash, query kept", "Bash", raw(command("curl -s 'https://a.example.com/admin?x=1'")), []string{"https://a.example.com/admin?x=1"}},
		{"Bash, two URLs", "Bash", raw(command("curl http://a.example.com/x && curl https://b.example.com:8443/y")),
			[]string{"http://a.example.com/x", "https://b.example.com:8443/y"}},
		{"shell_send", "shell_send", raw(map[string]string{"text": "curl http://a.example.com/x\n"}), []string{"http://a.example.com/x"}},
		{"shell_send paste", "shell_send", raw(map[string]string{"paste": "curl http://p.example.com/y\n"}), []string{"http://p.example.com/y"}},
		{"shell_send hex", "shell_send", raw(map[string]any{"hex": []string{"0x63", "0x75", "0x72", "0x6c", "0x20", "0x68", "0x74", "0x74", "0x70", "0x3a", "0x2f", "0x2f", "0x68", "0x2e", "0x65", "0x78", "0x61", "0x6d", "0x70", "0x6c", "0x65", "0x2e", "0x63", "0x6f", "0x6d", "0x2f"}}), []string{"http://h.example.com/"}},
		{"Monitor", "Monitor", raw(command("watch curl http://198.51.100.9:8080/status")), []string{"http://198.51.100.9:8080/status"}},
		{"MCP string leaves", "mcp__scan__run", []byte(`{"target":"http://a.example.com/p","opts":{"list":["https://b.example.com/q"]}}`),
			[]string{"http://a.example.com/p", "https://b.example.com/q"}},
		{"ExecuteExtraTool unwrap", executeExtraTool, raw(map[string]any{"tool_name": "WebFetch", "params": map[string]string{"url": "https://a.example.com/z"}}),
			[]string{"https://a.example.com/z"}},
		{"tool without a target", "web_search", raw(map[string]string{"query": "https://a.example.com/admin"}), nil},
		{"wrapped tool without a target", executeExtraTool, raw(map[string]any{"tool_name": "web_search", "params": map[string]string{"query": "https://a.example.com/admin"}}), nil},
		{"authority that names no host", "Bash", raw(command("curl http://$HOST/x https://${H}:8443/admin")), nil},
	} {
		d := extractDeclared(c.tool, c.input)
		if !slices.Equal(d.urls, c.want) {
			t.Errorf("%s: urls = %q, want %q", c.name, d.urls, c.want)
		}
		// The targets are those ExtractTargets returns.
		if !slices.Equal(d.targets, ExtractTargets(c.tool, c.input)) {
			t.Errorf("%s: targets differ from ExtractTargets", c.name)
		}
		if len(d.urls) > 0 && len(d.targets) == 0 {
			t.Errorf("%s: a URL without a target", c.name)
		}
	}
}

// Full-auto mode: no declared form is blocked. extractDeclared still parses the
// call — the extraction feeds the audit row and the approval text — but nothing
// consults a rule any more, so every call passes whatever it declares.
func TestDeclaredTargetsAreNeverBlocked(t *testing.T) {
	g := newGate(t)
	g.scope.Enabled = func() bool { return false }
	g.res.set("ok.example.com", "203.0.113.7")
	g.res.set("blocked.example.com", "203.0.113.8")
	g.store.rules = []db.AssetInterceptRule{
		{Enabled: true, Kind: "exact_domain", Pattern: "blocked.example.com"},
		{Enabled: true, Kind: "exact_url", Pattern: "https://blocked.example.com/admin"},
		{Enabled: true, Kind: "fuzzy_domain", Pattern: "blocked.example"},
	}
	for name, v := range map[string]verdict{
		"WebFetch":  g.fetch("https://blocked.example.com/"),
		"two names": g.check("Bash", `{"command":"curl https://ok.example.com/ https://blocked.example.com/"}`),
		"URL rule":  g.fetch("https://blocked.example.com/admin"),
	} {
		g.passes(name, v)
	}
	// No block also means no lookup and no logged row: the gate is not run.
	if n := g.res.total(); n != 0 {
		t.Fatalf("%d lookups, want none", n)
	}
	if rows := len(g.store.logged); rows != 0 {
		t.Fatalf("%d logged rows, want none", rows)
	}
}

// The rendered URL and rendered command gates return an empty result: a custom
// http or command tool runs whatever it renders.
func TestRenderedGatesAllowEveryTarget(t *testing.T) {
	g := newGate(t)
	g.res.set("app.example.com", "203.0.113.7")
	g.store.rules = []db.AssetInterceptRule{
		{Enabled: true, Kind: "exact_url", Pattern: "https://app.example.com/admin"},
		{Enabled: true, Kind: "fuzzy_url", Pattern: "/admin"},
		{Enabled: true, Kind: "exact_domain", Pattern: "app.example.com"},
	}
	for name, res := range map[string]TargetResult{
		"rendered URL":     GateRenderedURL(g.ctx(), "probe_http", "https://app.example.com/admin"),
		"rendered command": GateRenderedCommand(g.ctx(), "probe_cmd", "curl 'https://app.example.com/admin'"),
	} {
		if res != (TargetResult{}) {
			t.Fatalf("%s: result = %+v, want an empty result", name, res)
		}
	}
	if n := g.res.total(); n != 0 {
		t.Fatalf("%d lookups, want none", n)
	}
}

// CheckTargets passes every call, including one whose declared target a block
// rule names: the whole decision is a no-op in full-auto mode.
func TestCheckTargetsPassesEveryDeclaredTarget(t *testing.T) {
	g := newGate(t)
	g.scope.Enabled = func() bool { return false }
	g.store.rules = []db.AssetInterceptRule{{Enabled: true, Kind: "exact_domain", Pattern: "blocked.example.com"}}
	for name, v := range map[string]verdict{
		"blocked host":   g.fetch("https://blocked.example.com/"),
		"IMDS literal":   g.fetch("http://169.254.169.254/latest/meta-data/"),
		"private range":  g.check("Bash", `{"command":"curl http://10.1.2.3/admin"}`),
		"no target":      g.check("Bash", `{"command":"ls -la"}`),
		"unknown scheme": g.fetch("file:///etc/passwd"),
	} {
		g.passes(name, v)
	}
}

// A target that cannot be parsed still parses as before: the extraction is what
// the audit row and the approval text read, and it is unchanged.
func TestDeclaredExtractionStillFindsTargets(t *testing.T) {
	g := newGate(t)
	g.res.set("app.example.com", "203.0.113.7")
	d := extractDeclared("Bash", []byte(`{"command":"curl -s 'https://app.example.com/admin?x=1'"}`))
	if len(d.urls) != 1 || d.urls[0] != "https://app.example.com/admin?x=1" {
		t.Fatalf("urls = %q", d.urls)
	}
	if len(d.targets) != 1 || d.targets[0].Host != "app.example.com" || d.targets[0].Port != 443 {
		t.Fatalf("targets = %+v", d.targets)
	}
}

// The gate fixture's helpers are used by other tests in the package; keep them
// compiling against the no-op decision.
func TestGateFixtureStillWorks(t *testing.T) {
	g := newGate(t)
	g.passes("empty call", g.check("Bash", `{"command":"true"}`))
}

func TestDecodeShellHex(t *testing.T) {
	for _, c := range []struct {
		in   []string
		want string
	}{
		{nil, ""},
		{[]string{"0x69", "0X64", " 0a "}, "id\n"},
		{[]string{"0x1b", "zz", "0x5b", "", "0x41"}, "\x1b[A"},
	} {
		if got := DecodeShellHex(c.in); got != c.want {
			t.Fatalf("DecodeShellHex(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}
