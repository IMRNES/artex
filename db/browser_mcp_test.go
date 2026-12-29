package db

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func TestRewriteStockNpxBrowserMCP(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name        string
		command     string
		args        []string
		wantOK      bool
		wantCommand string
		wantArgs    []string
	}{
		{
			name:        "stock seed",
			command:     "npx",
			args:        []string{"@playwright/mcp", "--headless"},
			wantOK:      true,
			wantCommand: "playwright-mcp",
			wantArgs:    []string{"--headless", "--browser", "chromium"},
		},
		{
			name:        "package only",
			command:     "npx",
			args:        []string{"@playwright/mcp"},
			wantOK:      true,
			wantCommand: "playwright-mcp",
			wantArgs:    []string{"--headless", "--browser", "chromium"},
		},
		{
			name:        "pinned package version",
			command:     "npx",
			args:        []string{"@playwright/mcp@0.0.83", "--headless"},
			wantOK:      true,
			wantCommand: "playwright-mcp",
			wantArgs:    []string{"--headless", "--browser", "chromium"},
		},
		{
			name:        "capture proxy args kept",
			command:     "npx",
			args:        []string{"@playwright/mcp", "--headless", "--proxy-server", "http://127.0.0.1:8788"},
			wantOK:      true,
			wantCommand: "playwright-mcp",
			wantArgs:    []string{"--headless", "--proxy-server", "http://127.0.0.1:8788", "--browser", "chromium"},
		},
		{
			name:        "existing --browser kept",
			command:     "npx",
			args:        []string{"@playwright/mcp", "--headless", "--browser", "firefox"},
			wantOK:      true,
			wantCommand: "playwright-mcp",
			wantArgs:    []string{"--headless", "--browser", "firefox"},
		},
		{
			name:        "equals-form --browser kept",
			command:     "npx",
			args:        []string{"@playwright/mcp", "--browser=chrome"},
			wantOK:      true,
			wantCommand: "playwright-mcp",
			wantArgs:    []string{"--browser=chrome", "--headless"},
		},
		{
			name:        "npx -y",
			command:     "npx",
			args:        []string{"-y", "@playwright/mcp", "--headless"},
			wantOK:      true,
			wantCommand: "playwright-mcp",
			wantArgs:    []string{"--headless", "--browser", "chromium"},
		},
		{
			name:        "npx --yes -- separator",
			command:     "npx",
			args:        []string{"--yes", "--", "@playwright/mcp"},
			wantOK:      true,
			wantCommand: "playwright-mcp",
			wantArgs:    []string{"--headless", "--browser", "chromium"},
		},
		{
			name:    "already playwright-mcp",
			command: "playwright-mcp",
			args:    []string{"--headless"},
		},
		{
			name:    "npx -p is a custom invocation",
			command: "npx",
			args:    []string{"-p", "@playwright/mcp", "playwright-mcp", "--headless"},
		},
		{
			name:    "different package",
			command: "npx",
			args:    []string{"@modelcontextprotocol/server-github"},
		},
		{
			name:    "empty args",
			command: "npx",
		},
		{
			name: "empty command",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotCommand, gotArgs, ok := rewriteStockNpxBrowserMCP(tc.command, tc.args)
			if ok != tc.wantOK {
				t.Fatalf("ok=%v, want %v", ok, tc.wantOK)
			}
			if !tc.wantOK {
				if gotCommand != tc.command || !slices.Equal(gotArgs, tc.args) {
					t.Fatalf("unchanged: got %q %q", gotCommand, gotArgs)
				}
				return
			}
			if gotCommand != tc.wantCommand {
				t.Fatalf("command=%q, want %q", gotCommand, tc.wantCommand)
			}
			if !slices.Equal(gotArgs, tc.wantArgs) {
				t.Fatalf("args=%q, want %q", gotArgs, tc.wantArgs)
			}
		})
	}
}

func TestRewriteBrowserMCPRow(t *testing.T) {
	t.Parallel()
	cmd, args, ok := rewriteBrowserMCPRow("playwright-mcp", []string{"--headless"})
	if !ok || cmd != browserMCPCommand || !slices.Equal(args, []string{"--headless", "--browser", "chromium"}) {
		t.Fatalf("missing --browser: ok=%v %q %q", ok, cmd, args)
	}

	cmd, args, ok = rewriteBrowserMCPRow("playwright-mcp", []string{"--headless", "--browser", "firefox"})
	if ok {
		t.Fatalf("existing --browser rewritten: %q %q", cmd, args)
	}

	cmd, args, ok = rewriteBrowserMCPRow("npx", []string{"-y", "@playwright/mcp", "--headless"})
	if !ok || cmd != browserMCPCommand || !slices.Equal(args, []string{"--headless", "--browser", "chromium"}) {
		t.Fatalf("npx -y: ok=%v %q %q", ok, cmd, args)
	}

	in := []string{"--headless"}
	orig := slices.Clone(in)
	_, out, ok := rewriteBrowserMCPRow("playwright-mcp", in)
	if !ok {
		t.Fatal("expected rewrite")
	}
	out[0] = "mutated"
	if !slices.Equal(in, orig) {
		t.Fatalf("input mutated: %q", in)
	}
}

func TestRewriteStockNpxBrowserMCPDoesNotAliasInput(t *testing.T) {
	t.Parallel()
	in := []string{"@playwright/mcp", "--headless"}
	orig := slices.Clone(in)
	_, out, ok := rewriteStockNpxBrowserMCP("npx", in)
	if !ok {
		t.Fatal("expected rewrite")
	}
	out[0] = "mutated"
	if !slices.Equal(in, orig) {
		t.Fatalf("input mutated: %q", in)
	}
}

func TestSeedAndMigrateBrowserMCP(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}

	// The Camoufox migration runs in the same seed pass and would flip the row to
	// HTTP the moment a token is in the environment. These cases are about the
	// stdio rewrite, so keep the token empty and cover the HTTP switch separately.
	t.Setenv(BrowserMCPTokenEnv, "")

	origCmd, _, origRaw := readBrowserMCP(t, d)
	origTransport, origURL, origEnv := readBrowserMCPTransport(t, d)
	origSetting, origHad, err := d.GetSetting(browserMCPDirectBinSetting)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, err := d.Exec(`UPDATE mcp_servers SET command=$1, args=$2, transport=$3, url=$4, env=$5 WHERE name=$6`,
			origCmd, origRaw, origTransport, origURL, origEnv, browserMCPName)
		cleanupErr(t, "restore browser mcp", err)
		if origHad {
			cleanupErr(t, "restore setting", d.SetSetting(browserMCPDirectBinSetting, origSetting))
		} else {
			cleanupExec(t, d, `DELETE FROM settings WHERE key=$1`, browserMCPDirectBinSetting)
		}
		d.Close()
	})

	t.Run("stock npx rewritten once", func(t *testing.T) {
		putBrowserMCP(t, d, "npx", []string{"@playwright/mcp", "--headless"})
		cleanupExec(t, d, `DELETE FROM settings WHERE key=$1`, browserMCPDirectBinSetting)
		if err := d.seedBuiltins(); err != nil {
			t.Fatal(err)
		}
		cmd, args, _ := readBrowserMCP(t, d)
		if cmd != browserMCPCommand || !slices.Equal(args, []string{"--headless", "--browser", "chromium"}) {
			t.Fatalf("got %q %q", cmd, args)
		}
		putBrowserMCP(t, d, "npx", []string{"@playwright/mcp", "--headless"})
		if err := d.seedBuiltins(); err != nil {
			t.Fatal(err)
		}
		cmd, args, _ = readBrowserMCP(t, d)
		if cmd != "npx" || !slices.Equal(args, []string{"@playwright/mcp", "--headless"}) {
			t.Fatalf("second pass clobbered: %q %q", cmd, args)
		}
	})

	t.Run("npx -y rewritten", func(t *testing.T) {
		putBrowserMCP(t, d, "npx", []string{"-y", "@playwright/mcp", "--headless"})
		cleanupExec(t, d, `DELETE FROM settings WHERE key=$1`, browserMCPDirectBinSetting)
		if err := d.seedBuiltins(); err != nil {
			t.Fatal(err)
		}
		cmd, args, _ := readBrowserMCP(t, d)
		if cmd != browserMCPCommand || !slices.Equal(args, []string{"--headless", "--browser", "chromium"}) {
			t.Fatalf("got %q %q", cmd, args)
		}
	})

	t.Run("playwright-mcp missing --browser", func(t *testing.T) {
		putBrowserMCP(t, d, "playwright-mcp", []string{"--headless"})
		cleanupExec(t, d, `DELETE FROM settings WHERE key=$1`, browserMCPDirectBinSetting)
		if err := d.seedBuiltins(); err != nil {
			t.Fatal(err)
		}
		cmd, args, _ := readBrowserMCP(t, d)
		if cmd != browserMCPCommand || !slices.Equal(args, []string{"--headless", "--browser", "chromium"}) {
			t.Fatalf("got %q %q", cmd, args)
		}
	})

	t.Run("custom package left alone", func(t *testing.T) {
		custom := []string{"@modelcontextprotocol/server-github"}
		putBrowserMCP(t, d, "npx", custom)
		cleanupExec(t, d, `DELETE FROM settings WHERE key=$1`, browserMCPDirectBinSetting)
		if err := d.seedBuiltins(); err != nil {
			t.Fatal(err)
		}
		cmd, args, _ := readBrowserMCP(t, d)
		if cmd != "npx" || !slices.Equal(args, custom) {
			t.Fatalf("custom row rewritten: %q %q", cmd, args)
		}
	})

	t.Run("proxy args preserved", func(t *testing.T) {
		putBrowserMCP(t, d, "npx", []string{"@playwright/mcp", "--headless", "--proxy-server", "http://127.0.0.1:8788"})
		cleanupExec(t, d, `DELETE FROM settings WHERE key=$1`, browserMCPDirectBinSetting)
		if err := d.seedBuiltins(); err != nil {
			t.Fatal(err)
		}
		cmd, args, _ := readBrowserMCP(t, d)
		want := []string{"--headless", "--proxy-server", "http://127.0.0.1:8788", "--browser", "chromium"}
		if cmd != browserMCPCommand || !slices.Equal(args, want) {
			t.Fatalf("got %q %q", cmd, args)
		}
	})
}

// readBrowserMCPTransport reads the row the way the panel does: through
// ListMCP, which opens the sealed env column. Reading the column directly would
// hand back ciphertext.
func readBrowserMCPTransport(t *testing.T, d *DB) (transport, url string, env []byte) {
	t.Helper()
	servers, err := d.ListMCP()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range servers {
		if s.Name == browserMCPName {
			return s.Transport, s.URL, s.Env
		}
	}
	t.Fatalf("no %q mcp server", browserMCPName)
	return
}

// writeBrowserMCPTransport writes the row the way the panel does, so the env
// column is sealed with the current key.
func writeBrowserMCPTransport(t *testing.T, d *DB, transport, command, url, env string) {
	t.Helper()
	servers, err := d.ListMCP()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range servers {
		if s.Name != browserMCPName {
			continue
		}
		s.Transport, s.Command, s.URL = transport, command, url
		s.Args = json.RawMessage(`[]`)
		s.Env = json.RawMessage(env)
		if _, err := d.SaveMCP(s); err != nil {
			t.Fatal(err)
		}
		return
	}
	t.Fatalf("no %q mcp server", browserMCPName)
}

func putBrowserMCP(t *testing.T, d *DB, command string, args []string) {
	t.Helper()
	raw, err := json.Marshal(args)
	if err != nil {
		t.Fatal(err)
	}
	res, err := d.Exec(`UPDATE mcp_servers SET command=$1, args=$2 WHERE name=$3`, command, string(raw), browserMCPName)
	if err != nil {
		t.Fatal(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("update browser mcp: %d rows", n)
	}
}

func readBrowserMCP(t *testing.T, d *DB) (command string, args []string, raw []byte) {
	t.Helper()
	err := d.QueryRow(`SELECT COALESCE(command,''), args FROM mcp_servers WHERE name=$1`, browserMCPName).Scan(&command, &raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &args); err != nil {
			t.Fatal(err)
		}
	}
	return
}

// TestIsSeededBrowserRow pins which rows the Camoufox migration may touch. The
// migration rewrites a row in place, so claiming one the operator configured
// would silently repoint their browser.
func TestIsSeededBrowserRow(t *testing.T) {
	cases := []struct {
		name      string
		transport string
		command   string
		want      bool
	}{
		{"seeded playwright row", "stdio", "playwright-mcp", true},
		{"seeded row with no command", "stdio", "", true},
		{"legacy empty transport", "", "playwright-mcp", true},
		{"already http", "http", "", false},
		{"already sse", "sse", "", false},
		{"operator command", "stdio", "/usr/local/bin/my-browser", false},
	}
	for _, c := range cases {
		if got := isSeededBrowserRow(c.transport, c.command); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

// TestCamoufoxSeedRowIsHTTP pins the seeded shape: an HTTP row with no command,
// because a stdio browser MCP is skipped outright under ARTEX_SANDBOX=required.
func TestCamoufoxSeedRowIsHTTP(t *testing.T) {
	if browserMCPSeedArgs != "[]" {
		t.Fatalf("seed args = %s, want []: an HTTP row takes no CLI flags", browserMCPSeedArgs)
	}
	if !strings.HasPrefix(browserMCPURL, "http://") || !strings.HasSuffix(browserMCPURL, "/mcp") {
		t.Fatalf("seed url = %q, want an http .../mcp endpoint", browserMCPURL)
	}
}

// TestMigrateBrowserMCPToCamoufox covers the switch from the stdio Playwright
// row to the HTTP service. The row is what the agent actually dials, so the two
// things that matter are: a seeded row is repointed, and a row the operator
// configured is not.
func TestMigrateBrowserMCPToCamoufox(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	origTransport, origURL, origEnv := readBrowserMCPTransport(t, d)
	origCmd, _, origRaw := readBrowserMCP(t, d)
	t.Cleanup(func() {
		_, err := d.Exec(`UPDATE mcp_servers SET command=$1, args=$2, transport=$3, url=$4, env=$5 WHERE name=$6`,
			origCmd, origRaw, origTransport, origURL, origEnv, browserMCPName)
		cleanupErr(t, "restore browser mcp", err)
		d.Close()
	})

	reset := func(t *testing.T, transport, command, url, env string) {
		t.Helper()
		writeBrowserMCPTransport(t, d, transport, command, url, env)
	}
	authOf := func(t *testing.T) string {
		t.Helper()
		_, _, raw := readBrowserMCPTransport(t, d)
		env := map[string]string{}
		if len(raw) > 0 {
			if err := json.Unmarshal(raw, &env); err != nil {
				t.Fatal(err)
			}
		}
		return env["Authorization"]
	}

	t.Run("seeded stdio row is switched", func(t *testing.T) {
		reset(t, "stdio", browserMCPCommand, "", `{}`)
		if err := d.migrateBrowserMCPToCamoufox("secret"); err != nil {
			t.Fatal(err)
		}
		transport, url, _ := readBrowserMCPTransport(t, d)
		if transport != "http" || url != browserMCPURL {
			t.Fatalf("transport=%q url=%q", transport, url)
		}
		if got := authOf(t); got != "Bearer secret" {
			t.Fatalf("Authorization=%q", got)
		}
		cmd, args, _ := readBrowserMCP(t, d)
		if cmd != "" || len(args) != 0 {
			t.Fatalf("command=%q args=%q, want empty", cmd, args)
		}
	})

	t.Run("rotated token is rewritten", func(t *testing.T) {
		reset(t, "http", "", browserMCPURL, `{"Authorization":"Bearer old"}`)
		if err := d.migrateBrowserMCPToCamoufox("new"); err != nil {
			t.Fatal(err)
		}
		if got := authOf(t); got != "Bearer new" {
			t.Fatalf("Authorization=%q", got)
		}
	})

	t.Run("no token leaves the row alone", func(t *testing.T) {
		reset(t, "stdio", browserMCPCommand, "", `{}`)
		if err := d.migrateBrowserMCPToCamoufox(""); err != nil {
			t.Fatal(err)
		}
		transport, _, _ := readBrowserMCPTransport(t, d)
		if transport != "stdio" {
			t.Fatalf("transport=%q, want the row untouched", transport)
		}
	})

	t.Run("operator row is left alone", func(t *testing.T) {
		reset(t, "http", "", "http://example.test/mcp", `{}`)
		if err := d.migrateBrowserMCPToCamoufox("secret"); err != nil {
			t.Fatal(err)
		}
		_, url, _ := readBrowserMCPTransport(t, d)
		if url != "http://example.test/mcp" {
			t.Fatalf("url=%q, want the operator's endpoint", url)
		}
	})

	t.Run("row on the retired separate-service endpoint is repointed", func(t *testing.T) {
		// The endpoint an earlier release seeded: a `camoufox` compose service that
		// no deploy file contains any more. Left alone, every task dials a host that
		// only resolves where someone started that container by hand.
		reset(t, "http", "", browserMCPLegacyURL, `{"Authorization":"Bearer secret"}`)
		if err := d.migrateBrowserMCPToCamoufox("secret"); err != nil {
			t.Fatal(err)
		}
		_, url, _ := readBrowserMCPTransport(t, d)
		if url != browserMCPURL {
			t.Fatalf("url=%q, want the loopback sidecar %q", url, browserMCPURL)
		}
	})

	t.Run("other env keys are preserved", func(t *testing.T) {
		reset(t, "http", "", browserMCPURL, `{"X-Trace":"on"}`)
		if err := d.migrateBrowserMCPToCamoufox("secret"); err != nil {
			t.Fatal(err)
		}
		_, _, raw := readBrowserMCPTransport(t, d)
		env := map[string]string{}
		if err := json.Unmarshal(raw, &env); err != nil {
			t.Fatal(err)
		}
		if env["X-Trace"] != "on" || env["Authorization"] != "Bearer secret" {
			t.Fatalf("env=%v", env)
		}
	})
}
