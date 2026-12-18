package server

// proxy_subscription.go — egress proxy subscription links (approach ported from the full-chain Sentinel subscription.ts):
// fetch the subscription URL (usually a base64 node list) → parse out usable socks5/http/https proxies → health check →
// rotate the settings of the global egress proxy. Protocols needing local conversion such as ss/vmess are not used directly and are skipped.
// The config lives in the settings key global_proxy_subscription; when unset the whole feature stays silent.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"io"
	"log"

	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/traffic"
)

const (
	settingProxySubscription = "global_proxy_subscription"
	proxySubCheckTimeout     = 10 * time.Second
	proxySubInterval         = 10 * time.Minute
	// proxySubCheckMaxNodes caps how many subscription nodes one check probes
	// concurrently, so a long subscription cannot flood the echo host or the
	// egress governor.
	proxySubCheckMaxNodes = 20
)

func (s *Server) proxySubGet(w http.ResponseWriter, r *http.Request) {
	v, _, _ := s.m.PG().GetSetting(settingProxySubscription)
	writeJSON(w, 200, map[string]any{"url": v})
}

func (s *Server) proxySubSet(w http.ResponseWriter, r *http.Request) {
	var body struct {
		URL string `json:"url"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	v := strings.TrimSpace(body.URL)
	if v != "" {
		if _, err := url.Parse(v); err != nil {
			writeErr(w, 400, "invalid subscription URL: "+err.Error())
			return
		}
	}
	if err := s.m.PG().SetSetting(settingProxySubscription, v); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	// Try one refresh immediately (async, does not block saving the config)
	go s.refreshProxySubscription()
	writeJSON(w, 200, map[string]any{"ok": true, "url": v})
}

// GET /api/settings/proxy-subscription/check?url=... — manually trigger parsing and return usable nodes (for debugging).
func (s *Server) proxySubCheck(w http.ResponseWriter, r *http.Request) {
	u := r.URL.Query().Get("url")
	if u == "" {
		if v, _, _ := s.m.PG().GetSetting(settingProxySubscription); v != "" {
			u = v
		}
	}
	if u == "" {
		writeErr(w, 400, "no subscription URL configured")
		return
	}
	proxies, err := fetchProxySubscription(u)
	if err != nil {
		// 1952: the raw error text (differences like dial tcp 172.25.x.x:port: connection refused/i/o timeout) forms an internal
		// port-scanning oracle. The API returns only a category; the raw text goes to the server log.
		msg := err.Error()
		if isNetworkDialError(err) {
			log.Printf("[proxy-sub] check fetch failed (%s): %v", u, err)
			msg = "cannot reach the subscription URL (connection failed or timed out)"
		}
		writeJSON(w, 200, map[string]any{"error": msg})
		return
	}
	// Concurrent health checks (the first proxySubCheckMaxNodes nodes, so a long
	// subscription cannot flood the echo host or the egress governor)
	echo, eerr := s.proxyCheckEcho()
	if eerr != nil {
		writeErr(w, 409, eerr.Error())
		return
	}
	type checked struct {
		Proxy    string `json:"proxy"`
		OK       bool   `json:"ok"`
		MS       int64  `json:"ms"`
		Mode     string `json:"mode"`
		EgressIP string `json:"egress_ip,omitempty"`
		Error    string `json:"error,omitempty"`
	}
	nodes := proxies
	if len(nodes) > proxySubCheckMaxNodes {
		nodes = nodes[:proxySubCheckMaxNodes]
	}
	var wg sync.WaitGroup
	results := make([]checked, len(nodes))
	for i, px := range nodes {
		wg.Add(1)
		go func(i int, px string) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(r.Context(), proxyCheckTimeout)
			defer cancel()
			res := probeSubProxy(ctx, px, echo, i)
			results[i] = checked{
				Proxy: px, OK: res.OK, MS: res.LatencyMS, Mode: res.Mode,
				EgressIP: res.EgressIP, Error: res.Error,
			}
		}(i, px)
	}
	wg.Wait()
	// Healthy nodes first, then by latency; a failed check has no latency.
	sort.Slice(results, func(a, b int) bool {
		if results[a].OK != results[b].OK {
			return results[a].OK
		}
		return results[a].MS < results[b].MS
	})
	writeJSON(w, 200, map[string]any{"nodes": results, "total": len(proxies)})
}

var (
	proxySubMu       sync.Mutex
	proxySubFetching bool
)

// refreshProxySubscription fetches the subscription → parses nodes → health checks → writes the fastest healthy node
// to the global egress proxy. Used by both the background poller and manual triggers.
func (s *Server) refreshProxySubscription() {
	u, ok, _ := s.m.PG().GetSetting(settingProxySubscription)
	if !ok || strings.TrimSpace(u) == "" {
		return
	}
	proxySubMu.Lock()
	if proxySubFetching {
		proxySubMu.Unlock()
		return
	}
	proxySubFetching = true
	proxySubMu.Unlock()
	done := func() {
		proxySubMu.Lock()
		proxySubFetching = false
		proxySubMu.Unlock()
	}

	proxies, err := fetchProxySubscription(u)
	if err != nil {
		log.Printf("[proxy-sub] failed to fetch subscription: %v", err)
		done()
		return
	}
	if len(proxies) == 0 {
		log.Printf("[proxy-sub] subscription has no usable socks5/http nodes")
		done()
		return
	}
	// Sequential health check (first 8), pick the first healthy node
	echo, eerr := s.proxyCheckEcho()
	if eerr != nil {
		log.Printf("[proxy-sub] invalid proxy_check_url, keeping the current egress unchanged: %v", eerr)
		done()
		return
	}
	picked := ""
	baseCtx := s.ctx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	for i, px := range proxies {
		if i >= 8 {
			break
		}
		ctx, cancel := context.WithTimeout(baseCtx, proxyCheckTimeout)
		res := probeSubProxy(ctx, px, echo, i)
		cancel()
		if res.OK {
			picked = px
			break
		}
	}
	done()
	if picked == "" {
		log.Printf("[proxy-sub] no healthy subscription nodes, keeping the current egress unchanged")
		return
	}
	if err := s.m.SetGlobalProxy(picked); err != nil {
		log.Printf("[proxy-sub] failed to write the global proxy: %v", err)
		return
	}
	log.Printf("[proxy-sub] global egress proxy updated: %s", picked)
}

// StartProxySubscriptionLoop polls the subscription: refreshed every 10 minutes (idempotent, one per process).
func (s *Server) StartProxySubscriptionLoop() {
	// Captured once: a loop that re-read s.ctx each iteration races with a
	// caller replacing the field (tests restart subsystems on a fresh context).
	ctx := s.ctx
	go func() {
		t := time.NewTicker(proxySubInterval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				s.refreshProxySubscription()
			}
		}
	}()
}

// isNetworkDialError reports whether the error carries network-layer detail (dial/connect kinds) — such raw text is no longer echoed.
func isNetworkDialError(err error) bool {
	if err == nil {
		return false
	}
	if ue, ok := err.(interface{ Unwrap() error }); ok && ue.Unwrap() != nil {
		return true // transport error wrapped by url.Error
	}
	s := err.Error()
	return strings.Contains(s, "dial") || strings.Contains(s, "connect") ||
		strings.Contains(s, "timeout") || strings.Contains(s, "refused") ||
		strings.Contains(s, "lookup ") || strings.Contains(s, "no such host")
}

// fetchProxySubscription fetches the subscription link and parses out the socks5/http/https proxy list.
// Two formats are supported: a plain-text node list and a base64-encoded node list.
func fetchProxySubscription(subURL string) ([]string, error) {
	client := &http.Client{Timeout: proxySubCheckTimeout}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, subURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "FORANG/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	text := strings.TrimSpace(string(body))
	if strings.HasPrefix(text, "{") || strings.HasPrefix(text, "[") {
		return nil, fmt.Errorf("subscription returned JSON (probably a clash config); only base64/plaintext node lists are supported for now")
	}
	// First try decoding as base64 (the common form for airport subscriptions)
	if !strings.Contains(text, "://") {
		if dec, err := base64.StdEncoding.DecodeString(text); err == nil && strings.Contains(string(dec), "://") {
			text = strings.TrimSpace(string(dec))
		} else if dec, err := base64.URLEncoding.DecodeString(text); err == nil && strings.Contains(string(dec), "://") {
			text = strings.TrimSpace(string(dec))
		}
	}
	var out []string
	seen := map[string]bool{}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		lower := strings.ToLower(line)
		if strings.HasPrefix(lower, "socks5://") || strings.HasPrefix(lower, "socks://") {
			line = "socks5://" + strings.TrimPrefix(strings.TrimPrefix(line, "socks5://"), "socks://")
		} else if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
			// keep
		} else {
			continue // ss://, vmess://, trojan:// and other protocols needing local conversion are not supported yet
		}
		if !seen[line] {
			seen[line] = true
			out = append(out, line)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("the subscription contains no socks5/http proxy nodes")
	}
	return out, nil
}

// proxyCheckEcho reads the operator's echo URL (proxy_check_url). Empty and
// unset both mean reachability-only checks. A stored value that no longer
// validates is reported so callers can refuse the check rather than silently
// downgrade to reachability.
func (s *Server) proxyCheckEcho() (*url.URL, error) {
	raw, _, err := s.m.PG().GetSetting(settingProxyCheckURL)
	if err != nil {
		return nil, err
	}
	return validateProxyCheckURL(raw)
}

// probeSubProxy checks one subscription node with the same probe, pacing and
// fixed error messages as the proxy pool check. idx only names the governor
// bucket when there is no echo URL: the node's host and port stay out of logs.
func probeSubProxy(ctx context.Context, proxyURL string, echo *url.URL, idx int) proxyCheckResult {
	proxy, err := traffic.ValidateProxyURL(proxyURL)
	if err != nil {
		return proxyCheckResult{Mode: proxyCheckMode(echo), Error: msgProxyCheckInvalid}
	}
	pace := echo
	if pace == nil {
		pace = &url.URL{Scheme: "https", Host: "proxy-sub-node-" + strconv.Itoa(idx) + ".check.invalid"}
	}
	res, err := egress.Do(egress.Current(), ctx, pace, func() (proxyCheckResult, error) {
		return probeProxy(ctx, proxy, echo), nil
	})
	if err != nil { // waited for a pacing slot until the check timed out
		return proxyCheckResult{Mode: proxyCheckMode(echo), Error: msgProxyCheckTimeout}
	}
	return res
}

func proxyCheckMode(echo *url.URL) string {
	if echo != nil {
		return proxyCheckEcho
	}
	return proxyCheckReachability
}
