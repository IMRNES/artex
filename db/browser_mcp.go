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
	// browserMCPURL is the seeded transport. Camoufox runs as its own service
	// (Dockerfile.camoufox) and speaks MCP over HTTP; a stdio browser MCP is
	// skipped outright while ARTEX_SANDBOX=required, because the panel must not
	// start agent-controlled local processes.
	browserMCPURL = "http://camoufox:9420/mcp"
	// browserMCPTokenEnv names the variable holding the Camoufox service token.
	// It is the same value on both containers, set in .env.
	browserMCPTokenEnv = "CAMOUFOX_AGENT_TOKEN"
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

// migrateBrowserMCPToCamoufox makes the browser row point at the Camoufox HTTP
// service with a working Authorization header. The row it replaces is the stdio
// Playwright MCP, which ARTEX_SANDBOX=required skips, so leaving it in place
// would mean every task runs without a browser. Only a row this package seeds is
// touched: a row the operator repointed (a different URL, a transport that is
// neither stdio nor http-to-this-service) is left exactly as it is.
//
// It runs on every start and is idempotent, because the token can be rotated in
// .env and the row has to follow. Without a token it does nothing at all — the
// service rejects every request unauthenticated, so a half-written row would be
// worse than the stdio row it replaces.
func (d *DB) migrateBrowserMCPToCamoufox(token string) error {
	if token == "" {
		return nil
	}
	var id int64
	var transport string
	var command, url string
	var envRaw []byte
	err := d.QueryRow(`SELECT id, transport, COALESCE(command,''), COALESCE(url,''), COALESCE(env,'{}'::jsonb) FROM mcp_servers WHERE name=$1`, browserMCPName).
		Scan(&id, &transport, &command, &url, &envRaw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read browser mcp: %w", err)
	}
	// A row already on this service is ours too: it may predate the token, or
	// the token may have been rotated since.
	alreadyOurs := url == browserMCPURL
	if !alreadyOurs && !isSeededBrowserRow(transport, command) {
		return nil
	}
	env := map[string]string{}
	if len(envRaw) > 0 {
		if err := json.Unmarshal(envRaw, &env); err != nil {
			// The operator wrote something we cannot merge into; do not guess.
			return nil
		}
	}
	want := "Bearer " + token
	if alreadyOurs && env["Authorization"] == want && transport == "http" {
		return nil
	}
	env["Authorization"] = want
	raw, err := json.Marshal(env)
	if err != nil {
		return fmt.Errorf("encode browser mcp env: %w", err)
	}
	if _, err := d.Exec(
		`UPDATE mcp_servers SET transport='http', command='', args='[]'::jsonb, url=$1, env=$2 WHERE id=$3`,
		browserMCPURL, string(raw), id); err != nil {
		return fmt.Errorf("switch browser mcp to camoufox: %w", err)
	}
	return nil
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
