package server

// netexit.go — test network egress (split routing between intranet and internet):
//   When a cable is plugged directly into the intranet test entry point, the Linux routing table
//   already makes every tool reach the intranet (the direct exit needs no configuration); when the
//   platform is not on the intranet, socks5/http proxy exits can be configured. Each exit can be
//   bound to CIDR rules — platform-native tools (port scan / directory scan / fingerprint /
//   Webshell) pick an exit by "match the target IP against the CIDRs", complementing the global
//   proxy of the agent Bash (HTTP_PROXY/ALL_PROXY).
//
//   GET  /api/network/exits        exit + rule configuration
//   PUT  /api/network/exits        save (validates CIDR / proxy URL)
//   POST /api/network/check        connectivity self-check: probe a sample target from an exit over its own path

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sort"
	"time"

	"golang.org/x/net/proxy"
)

// insecureTLSConf is a lenient TLS config for the self-signed certificates common on pentest targets.
func insecureTLSConf() *tls.Config {
	return &tls.Config{InsecureSkipVerify: true} //nolint:gosec
}

// NetExit is one network exit. Type: direct (local direct connection via the system routing
// table — plugging the cable into the intranet port is enough) / socks5 / http (proxy address;
// Addr looks like socks5://10.0.0.1:1080 or http://user:pass@ip:port).
type NetExit struct {
	Name string `json:"name"`
	Type string `json:"type"` // direct | socks5 | http
	Addr string `json:"addr"` // empty for direct; full URL for a proxy
	Note string `json:"note"`
	// ProbeHost/ProbePort is this exit's self-check target (stored independently; empty = the direct
	// exit probes public DNS, a proxy exit probes reachability from the platform's egress side).
	// Once the cable is plugged in, fill in the intranet gateway to verify the intranet line.
	ProbeHost string `json:"probe_host,omitempty"`
	ProbePort int    `json:"probe_port,omitempty"`
}

// NetRoute maps a CIDR to an exit. Ordered match: the first hit wins; if none match, the default exit (DefaultExit) is used.
type NetRoute struct {
	CIDR     string `json:"cidr"`      // e.g. 192.168.0.0/16
	ExitName string `json:"exit_name"` // refers to NetExit.Name
}

// NetExitConfig is the whole configuration (settings KV, key=network_exits).
type NetExitConfig struct {
	Exits       []NetExit  `json:"exits"`
	Routes      []NetRoute `json:"routes"`
	DefaultExit string     `json:"default_exit"` // fallback exit name (usually the internet exit)
}

const netExitSettingKey = "network_exits"

func defaultNetExitConfig() NetExitConfig {
	return NetExitConfig{
		Exits: []NetExit{
			{Name: "Internet", Type: "direct", Note: "Default exit: direct connection via the local system routing table"},
			{Name: "Intranet Test", Type: "direct", Note: "Works as soon as the cable is plugged into the intranet test entry point; switch to a socks5/http proxy when the platform is not on the intranet"},
		},
		Routes: []NetRoute{
			{CIDR: "192.168.0.0/16", ExitName: "Intranet Test"},
			{CIDR: "10.0.0.0/8", ExitName: "Intranet Test"},
			{CIDR: "172.16.0.0/12", ExitName: "Intranet Test"},
		},
		DefaultExit: "Internet",
	}
}

// netExitConfig reads the config (with a 5s cache: every scanned host looks it up).
func (s *Server) netExitConfig() NetExitConfig {
	s.netExitMu.Lock()
	defer s.netExitMu.Unlock()
	if time.Since(s.netExitCacheAt) < 5*time.Second {
		return s.netExitCache
	}
	cfg := defaultNetExitConfig()
	if raw, ok, _ := s.m.PG().GetSetting(netExitSettingKey); ok && raw != "" {
		var loaded NetExitConfig
		if json.Unmarshal([]byte(raw), &loaded) == nil && len(loaded.Exits) > 0 {
			cfg = loaded
		}
	}
	s.netExitCache, s.netExitCacheAt = cfg, time.Now()
	return cfg
}

func (s *Server) invalidateNetExitCache() {
	s.netExitMu.Lock()
	s.netExitCacheAt = time.Time{}
	s.netExitMu.Unlock()
}

// findExit returns an exit by name; nil when not found.
func (c NetExitConfig) findExit(name string) *NetExit {
	for i := range c.Exits {
		if c.Exits[i].Name == name {
			return &c.Exits[i]
		}
	}
	return nil
}

// validate checks the config: valid CIDRs, existing route exits, valid proxy URLs, existing default exit.
func (c NetExitConfig) validate() error {
	seen := map[string]bool{}
	for _, e := range c.Exits {
		if e.Name == "" {
			return fmt.Errorf("exit name must not be empty")
		}
		if seen[e.Name] {
			return fmt.Errorf("duplicate exit name: %s", e.Name)
		}
		seen[e.Name] = true
		switch e.Type {
		case "direct":
		case "socks5", "http", "https":
			u, err := url.Parse(e.Addr)
			if err != nil || u.Host == "" {
				return fmt.Errorf("invalid proxy address for exit %s: %q", e.Name, e.Addr)
			}
		default:
			return fmt.Errorf("exit %s type must be direct/socks5/http", e.Name)
		}
	}
	for _, r := range c.Routes {
		if _, _, err := net.ParseCIDR(r.CIDR); err != nil {
			return fmt.Errorf("invalid CIDR: %s", r.CIDR)
		}
		if !seen[r.ExitName] {
			return fmt.Errorf("CIDR %s references a nonexistent exit %q", r.CIDR, r.ExitName)
		}
	}
	if c.DefaultExit != "" && !seen[c.DefaultExit] {
		return fmt.Errorf("default exit %q does not exist", c.DefaultExit)
	}
	return nil
}

// MatchExit picks an exit for the target host (IP or domain name). A domain that matches no CIDR goes to the default exit.
func (s *Server) MatchExit(host string) *NetExit {
	cfg := s.netExitConfig()
	if ip := net.ParseIP(host); ip != nil {
		for _, r := range cfg.Routes {
			if _, net4, err := net.ParseCIDR(r.CIDR); err == nil && net4.Contains(ip) {
				if e := cfg.findExit(r.ExitName); e != nil {
					return e
				}
			}
		}
	}
	if e := cfg.findExit(cfg.DefaultExit); e != nil {
		return e
	}
	return &NetExit{Name: "direct", Type: "direct"}
}

// ExitHTTPClient builds an HTTP client for an exit (direct = via the system routing table;
// socks5/http = through the proxy). Callers layer Timeout/InsecureSkipVerify on top themselves.
func ExitHTTPClient(e *NetExit, timeout time.Duration, insecureTLS bool) *http.Client {
	tr := &http.Transport{}
	if insecureTLS {
		tr.TLSClientConfig = insecureTLSConf()
	}
	switch e.Type {
	case "socks5", "http", "https":
		if u, err := url.Parse(e.Addr); err == nil && u.Host != "" {
			tr.Proxy = http.ProxyURL(u)
		}
	}
	return &http.Client{Timeout: timeout, Transport: tr}
}

// ExitDialContext returns a TCP dial function for an exit (used by port scans).
// direct → system routing (works once the cable is in the intranet port); socks5 → SOCKS5 dialing;
// an http proxy does not support arbitrary TCP dialing (CONNECT only), so it returns an explicit
// error telling the scan layer to switch to socks5.
func ExitDialContext(ctx context.Context, e *NetExit, timeout time.Duration) (func(ctx context.Context, network, addr string) (net.Conn, error), error) {
	if e == nil || e.Type == "direct" {
		d := &net.Dialer{Timeout: timeout}
		return d.DialContext, nil
	}
	if e.Type == "socks5" {
		u, err := url.Parse(e.Addr)
		if err != nil || u.Host == "" {
			return nil, fmt.Errorf("invalid socks5 exit address")
		}
		var auth *proxy.Auth
		if u.User != nil {
			pw, _ := u.User.Password()
			auth = &proxy.Auth{User: u.User.Username(), Password: pw}
		}
		d, err := proxy.SOCKS5("tcp", u.Host, auth, &net.Dialer{Timeout: timeout})
		if err != nil {
			return nil, err
		}
		if cd, ok := d.(proxy.ContextDialer); ok {
			return cd.DialContext, nil
		}
		return func(ctx context.Context, network, addr string) (net.Conn, error) {
			return d.Dial(network, addr)
		}, nil
	}
	return nil, fmt.Errorf("exit %s is an http proxy: arbitrary TCP dialing for port scans is unsupported, configure a socks5 exit or direct for this CIDR", e.Name)
}

// exitProxyFor is the exit proxy address the target URL should use (the direct exit returns an
// empty string = no proxy). Shared by the webshell API / agent injection callbacks.
func (s *Server) exitProxyFor(targetURL string) string {
	host := targetURL
	if u, err := url.Parse(targetURL); err == nil && u.Host != "" {
		host = u.Hostname()
	}
	if e := s.MatchExit(host); e != nil && (e.Type == "socks5" || e.Type == "http" || e.Type == "https") {
		return e.Addr
	}
	return ""
}

// ---- API ----

func (s *Server) netExitsGet(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"data": s.netExitConfig()})
}

func (s *Server) netExitsSet(w http.ResponseWriter, r *http.Request) {
	var cfg NetExitConfig
	if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if err := cfg.validate(); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	raw, _ := json.Marshal(cfg)
	if _, err := s.m.PG().Exec(`INSERT INTO settings (key, value) VALUES ($1,$2)
		ON CONFLICT (key) DO UPDATE SET value=$2`, netExitSettingKey, string(raw)); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.invalidateNetExitCache()
	writeJSON(w, 200, map[string]any{"data": cfg})
}

// netExitCheck connectivity self-check: POST {exit_name, probe_host, probe_port}
//
//	direct → local direct TCP probe; socks5/http → TCP through the proxy (socks5) or HTTP GET (http).
func (s *Server) netExitCheck(w http.ResponseWriter, r *http.Request) {
	var b struct {
		ExitName  string `json:"exit_name"`
		ProbeHost string `json:"probe_host"`
		ProbePort int    `json:"probe_port"`
	}
	if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
		writeErr(w, 400, "bad json")
		return
	}
	cfg := s.netExitConfig()
	e := cfg.findExit(b.ExitName)
	if e == nil {
		writeErr(w, 404, "exit not found")
		return
	}
	if b.ProbeHost == "" {
		b.ProbeHost = e.ProbeHost // the exit's own saved self-check target takes priority
		b.ProbePort = e.ProbePort
	}
	if b.ProbeHost == "" {
		b.ProbeHost = "223.5.5.5" // fallback: public DNS over TCP
		if b.ProbePort == 0 {
			b.ProbePort = 53
		}
	}
	if b.ProbePort == 0 {
		b.ProbePort = 80
	}
	addr := net.JoinHostPort(b.ProbeHost, fmt.Sprint(b.ProbePort))
	start := time.Now()

	if e.Type == "http" || e.Type == "https" {
		// HTTP proxy: verify the path with a GET http://probe (port 80) through the proxy
		client := ExitHTTPClient(e, 8*time.Second, true)
		req, _ := http.NewRequestWithContext(r.Context(), http.MethodGet, "http://"+addr+"/", nil)
		resp, err := client.Do(req)
		if err != nil {
			writeJSON(w, 200, map[string]any{"data": map[string]any{"ok": false, "error": "probe through proxy failed: " + err.Error(), "ms": time.Since(start).Milliseconds()}})
			return
		}
		resp.Body.Close()
		writeJSON(w, 200, map[string]any{"data": map[string]any{"ok": true, "detail": fmt.Sprintf("reachable through proxy: %s (HTTP %d)", addr, resp.StatusCode), "ms": time.Since(start).Milliseconds()}})
		return
	}

	dial, err := ExitDialContext(r.Context(), e, 5*time.Second)
	if err != nil {
		writeJSON(w, 200, map[string]any{"data": map[string]any{"ok": false, "error": err.Error()}})
		return
	}
	conn, err := dial(r.Context(), "tcp", addr)
	if err != nil {
		writeJSON(w, 200, map[string]any{"data": map[string]any{"ok": false, "error": "probe of " + addr + " failed: " + err.Error(), "ms": time.Since(start).Milliseconds()}})
		return
	}
	conn.Close()
	writeJSON(w, 200, map[string]any{"data": map[string]any{
		"ok": true, "detail": fmt.Sprintf("exit %s (%s) reached %s in %dms", e.Name, e.Type, addr, time.Since(start).Milliseconds()),
		"ms": time.Since(start).Milliseconds(),
	}})
}

// sortedExitNames feeds the UI dropdown.
func (c NetExitConfig) sortedExitNames() []string {
	names := make([]string, 0, len(c.Exits))
	for _, e := range c.Exits {
		names = append(names, e.Name)
	}
	sort.Strings(names)
	return names
}
