package server

// c2_linkage.go — C2 ↔ notification / fingerprint / POC / AI task linkage:
//   1) A new C2 beacon comes online → real-time DingTalk/Feishu push
//   2) Fingerprinting tool (callable by the agent, stored into assets)
//   3) Fingerprint → automatic POC matching → automatic AI pentest task creation
//   4) Asset discovery → automatic POC scan trigger

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	neturl "net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// ═══════════════════════════════════════════════════════════════
// 1) New C2 session → notification push
// ═══════════════════════════════════════════════════════════════

var (
	c2NotifiedSessions sync.Map // session_ids already pushed
)

// c2CheckNewSessions detects newly online beacons → pushes a notification.
// Called when load() refreshes the session list.
func (s *Server) c2CheckNewSessions(clients []any) {
	for _, c := range clients {
		m, ok := c.(map[string]any)
		if !ok {
			continue
		}
		id, _ := m["id"].(string)
		if id == "" {
			continue
		}
		// already pushed? skip
		if _, loaded := c2NotifiedSessions.LoadOrStore(id, true); loaded {
			continue
		}
		hostname, _ := m["hostname"].(string)
		ip, _ := m["internalIp"].(string)
		os, _ := m["osType"].(string)
		arch, _ := m["arch"].(string)

		title := fmt.Sprintf("🔴 New C2 Beacon online: %s", hostname)
		body := fmt.Sprintf("**Host**: %s\n**Internal IP**: %s\n**OS**: %s/%s\n**Session ID**: `%s`\n\n> Open Toolbox → C2 Command for details",
			hostname, ip, os, arch, truncateStr(id, 20))

		go func() {
			if err := s.sendAll(title, body); err != nil {
				// a failed notification does not affect the main flow
				_ = err
			}
			s.c2AuditHashed(id, hostname, "beacon_online", fmt.Sprintf("IP:%s OS:%s", ip, os))
		}()
	}
}

// ═══════════════════════════════════════════════════════════════
// 2) Fingerprinting (Agent tool + API)
// ═══════════════════════════════════════════════════════════════

// FingerPrint is a fingerprinting result.
type FingerPrint struct {
	URL         string `json:"url"`
	Title       string `json:"title"`
	Server      string `json:"server"`
	XPower      string `json:"x_powered_by"`
	Framework   string `json:"framework"`   // ThinkPHP/Spring/Django/Express...
	CMS         string `json:"cms"`         // WordPress/ Discuz /...
	Language    string `json:"language"`    // PHP/Java/Python/Node...
	Container   string `json:"container"`   // Tomcat/Nginx/Apache...
	Fingerprint string `json:"fingerprint"` // combined fingerprint description
}

// Fingerprint rule set (regex → tag)
var fingerprintRules = []struct {
	Header   string // which response header to check
	Pattern  string // regular expression
	Tag      string // tag value
	Category string // category
}{
	{"server", `(?i)nginx`, "Nginx", "container"},
	{"server", `(?i)apache`, "Apache", "container"},
	{"server", `(?i tomcat|tengine`, "Tomcat/Tengine", "container"},
	{"server", `(?i)iis`, "IIS", "container"},
	{"server", `(?i)jetty`, "Jetty", "container"},
	{"x-powered-by", `(?i)php`, "PHP", "language"},
	{"x-powered-by", `(?i)asp\.net`, "ASP.NET", "language"},
	{"x-powered-by", `(?i)express`, "Express/Node.js", "language"},
	{"x-powered-by", `(?i)servlet`, "Java Servlet", "language"},
	{"x-generator", `(?i)drupal`, "Drupal", "cms"},
	{"x-generator", `(?i)wordpress`, "WordPress", "cms"},
}

// GET /api/tools/fingerprint?url= — fingerprinting (HTTP response headers + body keywords).
func (s *Server) fingerprintAPI(w http.ResponseWriter, r *http.Request) {
	targetURL := r.URL.Query().Get("url")
	if targetURL == "" {
		writeErr(w, 400, "url is required")
		return
	}
	fp, err := s.doFingerprint(r.Context(), targetURL)
	if err != nil {
		writeErr(w, 502, "fingerprinting failed: "+err.Error())
		return
	}

	// store into assets
	_, _ = s.m.PG().Exec(`INSERT INTO assets (type, value, source, metadata)
		VALUES ('service', $1, 'fingerprint', $2)
		ON CONFLICT DO NOTHING`,
		targetURL, fp.Fingerprint)

	// store into the dictionary center (kind=fingerprint, reused by the Agent's dict_query and accumulated in the knowledge base)
	s.fingerprintToDict(fp)

	// POC matching
	matches := s.matchPOCByFingerprint(fp)

	// query the knowledge base: past experience with similar fingerprints
	kbHits := s.c2KBSearchCached(fp.Fingerprint)

	writeJSON(w, 200, map[string]any{"data": map[string]any{
		"fingerprint":   fp,
		"poc_matches":   matches,
		"kb_experience": kbHits,
	}})
}

// fingerprintToDict stores a fingerprint result in the dictionary center (kind=fingerprint).
// Each tag is accumulated as its own entry, queryable by the Agent with dict_query kind=fingerprint q=Nacos.
func (s *Server) fingerprintToDict(fp *FingerPrint) {
	tags := strings.Split(fp.Fingerprint, " / ")
	for _, tag := range tags {
		tag = strings.TrimSpace(tag)
		if tag == "" || tag == "Unknown" {
			continue
		}
		note := fmt.Sprintf("URL:%s Server:%s X-Powered-By:%s",
			truncateStr(fp.URL, 100), fp.Server, fp.XPower)
		s.dictAdd("fingerprint", tag, note, truncateStr(fp.URL, 100), "fingerprint", 0, 0)
	}
}

// validateFingerprintTargetURL rejects non-HTTP(S) schemes and loopback,
// link-local/metadata, or private IP targets to prevent panel-host SSRF.
func validateFingerprintTargetURL(raw string) error {
	u, err := neturl.Parse(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("invalid target URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("unsupported URL scheme %q (want http or https)", u.Scheme)
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return fmt.Errorf("target URL missing hostname")
	}
	if os.Getenv("ARTEX_ALLOW_PRIVATE_FINGERPRINT") == "1" {
		return nil
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || host == "metadata.google.internal" {
		return fmt.Errorf("fingerprint target host %q is blocked (loopback/metadata)", host)
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsPrivate() {
			return fmt.Errorf("fingerprint target IP %q is blocked (private/loopback/metadata)", host)
		}
	}
	return nil
}

// doFingerprint performs fingerprinting (a Server method: routes through a test network exit per target host).
func (s *Server) doFingerprint(ctx context.Context, url string) (*FingerPrint, error) {
	if err := validateFingerprintTargetURL(url); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")
	host := url
	if u, err := neturl.Parse(url); err == nil && u.Host != "" {
		host = u.Hostname()
	}
	client := ExitHTTPClient(s.MatchExit(host), 15*time.Second, true)
	clientCopy := *client
	clientCopy.CheckRedirect = func(r *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return fmt.Errorf("too many redirects")
		}
		return validateFingerprintTargetURL(r.URL.String())
	}
	resp, err := clientCopy.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	// read the first 4KB of the body to detect framework/CMS
	body := make([]byte, 4096)
	n, _ := resp.Body.Read(body)
	return fingerprintFromResponse(url, resp.Header, body[:n]), nil
}

// fingerprintFromResponse applies the fingerprint rules to an already-fetched
// HTTP response (headers + first 4KB of body). Shared by doFingerprint (panel
// fetch) and the sandbox probe endpoint (agent fetched inside the task sandbox).
func fingerprintFromResponse(url string, header http.Header, body []byte) *FingerPrint {
	fp := &FingerPrint{URL: url}
	fp.Title = header.Get("Title")
	fp.Server = header.Get("Server")
	fp.XPower = header.Get("X-Powered-By")
	bodyStr := string(body)

	// match rules
	var tags []string
	for _, rule := range fingerprintRules {
		headerVal := header.Get(rule.Header)
		if headerVal != "" && strings.Contains(strings.ToLower(headerVal), strings.ToLower(extractPattern(rule.Pattern))) {
			tags = append(tags, rule.Tag)
		}
	}

	// body keyword detection
	bodyChecks := map[string]string{
		"ThinkPHP": "thinkphp", "Laravel": "laravel", "Spring Boot": "spring",
		"Django": "django", "Flask": "flask", "WordPress": "wp-content",
		"Discuz": "discuz", "Typecho": "typecho", "Vue.js": "vue.js",
		"React": "react", "jQuery": "jquery", "Bootstrap": "bootstrap",
		"Nacos": "nacos", "Druid": "druid", "Eureka": "eureka",
		"Swagger": "swagger", "Kibana": "kibana", "Grafana": "grafana",
		"Jenkins": "jenkins", "Solr": "solr", "Zabbix": "zabbix",
	}
	for tag, keyword := range bodyChecks {
		if strings.Contains(strings.ToLower(bodyStr), keyword) {
			tags = append(tags, tag)
		}
	}

	fp.Fingerprint = strings.Join(tags, " / ")
	if fp.Fingerprint == "" {
		fp.Fingerprint = "Unknown"
	}
	return fp
}

// POST /api/tools/fingerprint/probe — the agent fetched the target response
// inside the task sandbox (ARTEX_SANDBOX=required: the panel host has no route
// to the target) and posts the status/headers/body head here so the same
// fingerprint rules, asset/dict stores, POC matching and KB lookup run.
func (s *Server) fingerprintProbeAPI(w http.ResponseWriter, r *http.Request) {
	var b struct {
		URL     string            `json:"url"`
		Status  int               `json:"status"`
		Header  map[string]string `json:"headers"`
		BodyB64 string            `json:"body_b64"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 2<<20)).Decode(&b); err != nil || strings.TrimSpace(b.URL) == "" {
		writeErr(w, 400, "url is required")
		return
	}
	if err := validateFingerprintTargetURL(b.URL); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	body, err := base64.StdEncoding.DecodeString(b.BodyB64)
	if err != nil {
		writeErr(w, 400, "body_b64 is not valid base64")
		return
	}
	if len(body) > 8192 {
		body = body[:8192]
	}
	hdr := make(http.Header, len(b.Header))
	for k, v := range b.Header {
		if k != "" {
			hdr.Set(k, v)
		}
	}
	fp := fingerprintFromResponse(b.URL, hdr, body)

	_, _ = s.m.PG().Exec(`INSERT INTO assets (type, value, source, metadata)
		VALUES ('service', $1, 'fingerprint', $2)
		ON CONFLICT DO NOTHING`,
		b.URL, fp.Fingerprint)
	s.fingerprintToDict(fp)
	matches := s.matchPOCByFingerprint(fp)
	kbHits := s.c2KBSearchCached(fp.Fingerprint)

	writeJSON(w, 200, map[string]any{"data": map[string]any{
		"fingerprint":   fp,
		"poc_matches":   matches,
		"kb_experience": kbHits,
	}})
}

func extractPattern(p string) string {
	// simplified: take the readable part of the regex
	return strings.TrimPrefix(strings.TrimPrefix(p, "(?i)"), "(?i")
}

// ═══════════════════════════════════════════════════════════════
// 3) Fingerprint → automatic POC matching
// ═══════════════════════════════════════════════════════════════

type POCMatch struct {
	POCID    string `json:"poc_id"`
	Name     string `json:"name"`
	Target   string `json:"target"`
	Severity string `json:"severity"`
	Reason   string `json:"reason"`
}

// matchPOCByFingerprint matches the POC library against a fingerprint.
func (s *Server) matchPOCByFingerprint(fp *FingerPrint) []POCMatch {
	matches := []POCMatch{}
	fpLower := strings.ToLower(fp.Fingerprint + " " + fp.Server + " " + fp.XPower + " " + fp.Title)

	rows, err := s.m.PG().Query(`SELECT id, name FROM pocs WHERE enabled=true LIMIT 500`)
	if err != nil {
		return matches
	}
	defer rows.Close()

	for rows.Next() {
		var id, name string
		if rows.Scan(&id, &name) != nil {
			continue
		}
		nameLower := strings.ToLower(name)
		// simple keyword match: the POC name contains a fingerprint keyword
		for _, kw := range strings.Fields(fpLower) {
			if len(kw) > 2 && strings.Contains(nameLower, kw) {
				matches = append(matches, POCMatch{
					POCID: id, Name: name, Target: fp.URL,
					Reason: fmt.Sprintf("fingerprint %q matched POC %q", kw, name),
				})
				break
			}
		}
		if len(matches) >= 10 {
			break
		}
	}
	return matches
}

// POST /api/tools/fingerprint/autotest — fingerprinting + POC matching + automatic AI pentest task creation.
func (s *Server) fingerprintAutoTest(w http.ResponseWriter, r *http.Request) {
	var b struct {
		URL string `json:"url"`
	}
	if err := json.NewDecoder(r.Body).Decode(&b); err != nil || b.URL == "" {
		writeErr(w, 400, "url is required")
		return
	}

	// 1) fingerprinting
	fp, err := s.doFingerprint(r.Context(), b.URL)
	if err != nil {
		writeErr(w, 502, "fingerprinting failed: "+err.Error())
		return
	}

	// 2) POC matching
	matches := s.matchPOCByFingerprint(fp)

	// 3) build the task goal
	var goalLines []string
	goalLines = append(goalLines, fmt.Sprintf("Perform a penetration test against target %s.", b.URL))
	goalLines = append(goalLines, fmt.Sprintf("Fingerprint result: %s (Server: %s, X-Powered-By: %s)", fp.Fingerprint, fp.Server, fp.XPower))
	if len(matches) > 0 {
		goalLines = append(goalLines, fmt.Sprintf("Matched %d POC templates:", len(matches)))
		for i, m := range matches {
			if i >= 5 {
				break
			}
			goalLines = append(goalLines, fmt.Sprintf("  %d. %s (%s)", i+1, m.Name, m.Reason))
		}
		goalLines = append(goalLines, "Verify the POCs above first, then continue with manual penetration testing.")
	} else {
		goalLines = append(goalLines, "No POC templates matched; proceed with manual penetration testing.")
	}
	goalLines = append(goalLines, "Submit discovered vulnerabilities with report_finding and bind screenshots with bind_finding_evidence.")

	// 4) create the exploration graph + AI pentest task (tasks need an exploration_id)
	goalStr := strings.Join(goalLines, "\n")
	taskName := fmt.Sprintf("Fingerprint-linked pentest: %s", fp.Fingerprint)

	// create the exploration graph
	var expID int64
	if err := s.m.PG().QueryRow(`INSERT INTO explorations(description, goal) VALUES ($1,$2) RETURNING id`,
		b.URL, goalStr).Scan(&expID); err != nil {
		writeErr(w, 500, "failed to create exploration graph: "+err.Error())
		return
	}
	// create the origin fact node
	originPayload, _ := json.Marshal(map[string]any{
		"summary":     "Fingerprint-linked task: " + taskName,
		"description": b.URL,
		"goal":        goalStr,
	})
	_, _ = s.m.PG().Exec(`INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin)
		VALUES ($1, 'fact', $2, 0, 'origin', 'system')`, expID, string(originPayload))

	// create the task
	var taskID int64
	err = s.m.PG().QueryRow(`INSERT INTO tasks (name, description, goal, exploration_id, category_id)
		VALUES ($1, $2, $3, $4, (SELECT id FROM task_categories WHERE name='Web' LIMIT 1))
		RETURNING id`, taskName, b.URL, goalStr, expID).Scan(&taskID)
	if err != nil {
		// retry without a category
		err = s.m.PG().QueryRow(`INSERT INTO tasks (name, description, goal, exploration_id)
			VALUES ($1, $2, $3, $4) RETURNING id`, taskName, b.URL, goalStr, expID).Scan(&taskID)
		if err != nil {
			writeErr(w, 500, "failed to create task: "+err.Error())
			return
		}
	}

	s.c2AuditHashed("", "", "fingerprint_autotest", fmt.Sprintf("URL:%s FP:%s POCs:%d Task:%d", b.URL, fp.Fingerprint, len(matches), taskID))

	writeJSON(w, 200, map[string]any{"data": map[string]any{
		"fingerprint": fp,
		"poc_matches": matches,
		"task_id":     taskID,
		"task_goal":   strings.Join(goalLines, "\n"),
		"message":     fmt.Sprintf("✅ fingerprint=%s, %d POCs matched, AI pentest task #%d created", fp.Fingerprint, len(matches), taskID),
	}})
}

// ═══════════════════════════════════════════════════════════════
// 4) Hook: detect new sessions when load() refreshes them
// ═══════════════════════════════════════════════════════════════

// initC2SessionNotify hooks new-session detection into c2StatusAPI.
func (s *Server) initC2SessionNotify() {
	// the original c2StatusAPI / load calls c2CheckNewSessions when refreshing the session list
	// injected in C2Console's load callback
}
