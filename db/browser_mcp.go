package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

const (
	browserMCPName    = "browser"
	browserMCPCommand = "playwright-mcp"
	// browserMCPURL is the seeded transport. gomoufox runs as a local HTTP MCP
	// sidecar inside the panel container on loopback (127.0.0.1:9420); a stdio
	// browser MCP is skipped outright while ARTEX_SANDBOX=required, because the
	// panel must not start agent-controlled local processes.
	browserMCPURL = "http://127.0.0.1:9420/mcp"
	// browserMCPLegacyURL is the endpoint an earlier release seeded for the same
	// service: a separate `camoufox` compose service. That service is not in any
	// deploy file any more, so a row still pointing at it dials a container that
	// only exists where someone started it by hand, and every task gets a dead
	// browser. A row on it is ours and is repointed like any other.
	browserMCPLegacyURL = "http://camoufox:9420/mcp"
	// BrowserMCPTokenEnv names the variable holding the gomoufox sidecar token.
	// The panel writes it onto the seeded row and start.sh passes it to the
	// sidecar, so both read the same value from .env.
	BrowserMCPTokenEnv = "CAMOUFOX_AGENT_TOKEN"
	// browserMCPDirectBinSetting gates the older rewrite from `npx
	// @playwright/mcp` to the image's playwright-mcp binary. It stays because a
	// row the operator edited by hand must not be rewritten a second time.
	browserMCPDirectBinSetting = "browser_mcp_direct_bin_v1"
)

// browserMCPSeedArgs is the JSON args array for a fresh browser MCP row. Empty:
// the transport is HTTP and every setting is the service's own environment.
const browserMCPSeedArgs = `[]`

// npxMetaFlags are npx switches that do not take a value and that still leave
// the following argument as the package spec. `-y` is the form the UI mock
// used; `--` is a common separator. Flags that take a value (`-p`, `--package`)
// are treated as a custom invocation and left alone.
var npxMetaFlags = map[string]bool{
	"-y":      true,
	"--yes":   true,
	"--":      true,
	"-q":      true,
	"--quiet": true,
}

func playwrightMCPPackageIndex(args []string) (int, bool) {
	for i := range args {
		a := args[i]
		if npxMetaFlags[a] {
			continue
		}
		if a == "@playwright/mcp" || strings.HasPrefix(a, "@playwright/mcp@") {
			return i, true
		}
		return 0, false
	}
	return 0, false
}

// rewriteStockNpxBrowserMCP converts `npx [@meta...] @playwright/mcp [...]` to
// the image's global playwright-mcp binary. ok is false when the row is not
// that invocation (the operator changed the command or the package).
func rewriteStockNpxBrowserMCP(command string, args []string) (string, []string, bool) {
	if command != "npx" {
		return command, args, false
	}
	idx, ok := playwrightMCPPackageIndex(args)
	if !ok {
		return command, args, false
	}
	rest := append([]string{}, args[idx+1:]...)
	if !hasCLIFlag(rest, "--headless") {
		rest = append(rest, "--headless")
	}
	if !hasCLIFlag(rest, "--browser") {
		rest = append(rest, "--browser", "chromium")
	}
	return browserMCPCommand, rest, true
}

// rewriteBrowserMCPRow is the one-time row rewrite: stock npx @playwright/mcp
// becomes playwright-mcp, and a playwright-mcp row that still has no --browser
// (the MCP defaults to a Chrome channel the image does not ship) gets
// --browser chromium. Any other command or package is left alone.
func rewriteBrowserMCPRow(command string, args []string) (string, []string, bool) {
	cmd, out, ok := rewriteStockNpxBrowserMCP(command, args)
	if !ok {
		cmd, out = command, append([]string{}, args...)
	}
	if cmd == browserMCPCommand && !hasCLIFlag(out, "--browser") {
		out = append(out, "--browser", "chromium")
		ok = true
	}
	return cmd, out, ok
}

// isSeededBrowserRow reports whether the browser row is still the stdio
// Playwright one this package seeds, rather than something the operator
// repointed. A row already on http/sse, or on a command we never wrote, is the
// operator's and must be left alone.
func isSeededBrowserRow(transport, command string) bool {
	if transport != "" && transport != "stdio" {
		return false
	}
	return command == "" || command == browserMCPCommand
}

// MigrateBrowserMCPToCamoufox makes the browser row point at the gomoufox HTTP
// sidecar with a working Authorization header. The row it replaces is the stdio
// Playwright MCP, which ARTEX_SANDBOX=required skips, so leaving it in place
// would mean every task runs without a browser. Only a row this package seeds is
// touched: a row the operator repointed (a different URL, a transport that is
// neither stdio nor http-to-this-service) is left exactly as it is.
//
// It runs on every start and is idempotent, because the token can be rotated in
// .env and the row has to follow. Without a token it does nothing at all — the
// sidecar refuses every request unauthenticated, so a half-written row would be
// worse than the stdio row it replaces.
//
// The name keeps "Camoufox" because the env var it reads does
// (CAMOUFOX_AGENT_TOKEN, already in every deployed .env) and because the browser
// it points at is still Camoufox, now driven by gomoufox instead of
// camoufox-agent. Renaming the exported function would be churn with no gain.
//
// It is the entry point for startup: it must run after InitSecrets, because it
// reads and writes the sealed mcp_servers.env column.
func (d *DB) MigrateBrowserMCPToCamoufox(token string) error {
	return d.migrateBrowserMCPToCamoufox(token)
}

func (d *DB) migrateBrowserMCPToCamoufox(token string) error {
	if token == "" {
		return nil
	}
	// Read through ListMCP: the env column is sealed at rest, and merging into
	// the ciphertext envelope would write a row the backfill cannot open.
	servers, err := d.ListMCP()
	if err != nil {
		return fmt.Errorf("read browser mcp: %w", err)
	}
	var srv *MCPServer
	for _, s := range servers {
		if s.Name == browserMCPName {
			srv = s
			break
		}
	}
	if srv == nil {
		return nil
	}
	// A row already on this service is ours too: it may predate the token, or
	// the token may have been rotated since. A row on the retired separate-service
	// endpoint is ours as well: nothing deploys that service any more, so leaving
	// it would hand every task a browser that cannot connect.
	alreadyOurs := srv.URL == browserMCPURL || srv.URL == browserMCPLegacyURL
	if !alreadyOurs && !isSeededBrowserRow(srv.Transport, srv.Command) {
		return nil
	}
	env := decodeStrMap(srv.Env)
	want := "Bearer " + token
	// Up to date means: this endpoint, this transport, this bearer. A row on the
	// legacy endpoint is not up to date however right its token is, which is the
	// case that left the panel dialing a service nothing deploys.
	if srv.URL == browserMCPURL && srv.Transport == "http" && env["Authorization"] == want {
		return nil
	}
	env["Authorization"] = want
	srv.Transport = "http"
	srv.Command = ""
	srv.Args = json.RawMessage(`[]`)
	srv.URL = browserMCPURL
	srv.Env = encodeJSON(env)
	if _, err := d.SaveMCP(srv); err != nil {
		return fmt.Errorf("switch browser mcp to camoufox: %w", err)
	}
	return nil
}

// decodeStrMap reads a JSON object of string values. A malformed or non-object
// value yields an empty map: the caller treats an unreadable env as nothing to
// merge into. The ciphertext envelope key is never a header, so it is dropped
// rather than sent.
func decodeStrMap(raw json.RawMessage) map[string]string {
	out := map[string]string{}
	if len(raw) == 0 {
		return out
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return map[string]string{}
	}
	delete(out, sealedJSONKey)
	return out
}

func encodeJSON(v any) json.RawMessage {
	raw, err := json.Marshal(v)
	if err != nil {
		return json.RawMessage(`{}`)
	}
	return raw
}

func hasCLIFlag(args []string, flag string) bool {
	eq := flag + "="
	for _, a := range args {
		if a == flag || strings.HasPrefix(a, eq) {
			return true
		}
	}
	return false
}

// migrateStockBrowserMCP rewrites a leftover stock `npx @playwright/mcp` browser
// MCP row once, and adds `--browser chromium` to a playwright-mcp row that
// still has none. Gated by a settings flag so an operator who later puts npx
// back is not rewritten on the next start. Any other command or package is
// left as-is.
func (d *DB) migrateStockBrowserMCP() error {
	if v, _, _ := d.GetSetting(browserMCPDirectBinSetting); v == "done" {
		return nil
	}
	var command string
	var argsRaw []byte
	err := d.QueryRow(`SELECT COALESCE(command,''), args FROM mcp_servers WHERE name=$1`, browserMCPName).Scan(&command, &argsRaw)
	if errors.Is(err, sql.ErrNoRows) {
		return d.SetSetting(browserMCPDirectBinSetting, "done")
	}
	if err != nil {
		return fmt.Errorf("read browser mcp: %w", err)
	}
	var args []string
	if len(argsRaw) > 0 {
		if err := json.Unmarshal(argsRaw, &args); err != nil {
			return d.SetSetting(browserMCPDirectBinSetting, "done")
		}
	}
	newCommand, newArgs, ok := rewriteBrowserMCPRow(command, args)
	if ok {
		raw, err := json.Marshal(newArgs)
		if err != nil {
			return fmt.Errorf("encode browser mcp args: %w", err)
		}
		if _, err := d.Exec(`UPDATE mcp_servers SET command=$1, args=$2 WHERE name=$3`, newCommand, string(raw), browserMCPName); err != nil {
			return fmt.Errorf("update browser mcp: %w", err)
		}
	}
	return d.SetSetting(browserMCPDirectBinSetting, "done")
}
