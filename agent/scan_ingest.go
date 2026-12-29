package agent

import (
	"bufio"
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// Deterministic ingestion of scanner output files (nmap -oX, nuclei -jsonl,
// httpx -json, ffuf -of json). The rules are the bbot parser's: only typed
// fields are read and validated, and every free-text field the target shapes
// (banner, product, title, template name, extracted value) is kept only inside
// one Go-quoted fact detail. It never reaches a summary, a notable
// item or an instruction.

// scanNotableMax caps the notable items returned per type.
const scanNotableMax = 20

// scanMaxItems caps the assets and facts one file may yield. The records past
// it are counted, not ingested, and the result is marked truncated.
const scanMaxItems = 50000

// scanIngest is what one scanner file yields: counters, the insert_assets
// items, the facts, and a capped list of notable items per type.
type scanIngest struct {
	Events, Ports, Skipped, Oversized, OverCap int
	Truncated                                  bool
	hosts, urls                                map[string]bool
	Assets                                     []assetInputItem
	Facts                                      []factItem
	Notable                                    map[string][]string
}

func newScanIngest() *scanIngest {
	return &scanIngest{hosts: map[string]bool{}, urls: map[string]bool{}, Notable: map[string][]string{}}
}

func (s *scanIngest) note(kind, item string) {
	if len(s.Notable[kind]) < scanNotableMax {
		s.Notable[kind] = append(s.Notable[kind], item)
	}
}

// full reports whether the item cap is reached; the record is then counted
// in OverCap and dropped. It is checked once per record, so the last record
// admitted may take the total slightly past the cap.
func (s *scanIngest) full() bool {
	if len(s.Assets)+len(s.Facts) < scanMaxItems {
		return false
	}
	s.OverCap++
	s.Truncated = true
	return true
}

// fact records a tool_output fact: the summary is built by the caller from
// typed fields only, the detail is the compact JSON of detail as one Go-quoted
// inert string.
func (s *scanIngest) fact(summary string, detail any) {
	b, _ := json.Marshal(detail)
	s.Facts = append(s.Facts, factItem{Summary: summary, Detail: strconv.Quote(string(b)), Source: factSourceToolOutput})
}

// scanHost returns h as a lower-case IP or hostname, "" when it is neither.
func scanHost(h string) string {
	h = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
	if ip := net.ParseIP(h); ip != nil {
		return ip.String()
	}
	if bbotHostRe.MatchString(h) {
		return h
	}
	return ""
}

// scanURL returns raw re-serialized without its userinfo, and its host, when
// it is an http(s) URL with a valid host, "" otherwise.
func scanURL(raw string) (string, string) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return "", ""
	}
	h := scanHost(u.Hostname())
	if h == "" {
		return "", ""
	}
	u.User = nil // credentials never reach an asset, a note or a fact
	return u.String(), h
}

// stripUserinfo removes the userinfo (user:pass@) from raw, a URL or a bare
// host[:port] as a scanner prints it, and keeps every other byte. It is for
// the raw values kept in a fact detail: unlike scanURL it never rejects, and a
// value with no userinfo, or a path with no authority, is returned unchanged.
func stripUserinfo(raw string) string {
	start := 0 // the authority follows "scheme://" or "//"; a bare value is all authority
	if i := strings.Index(raw, "//"); i == 0 || i > 0 && raw[i-1] == ':' && !strings.ContainsAny(raw[:i-1], "/?#@") {
		start = i + 2
	} else if strings.ContainsAny(raw, "/?#") {
		return raw
	}
	auth := raw[start:]
	if j := strings.IndexAny(auth, "/?#"); j >= 0 {
		auth = auth[:j]
	}
	if at := strings.LastIndex(auth, "@"); at >= 0 {
		return raw[:start] + raw[start+at+1:]
	}
	return raw
}

// scanHostOf reads a host from a URL, a host:port or a bare host.
func scanHostOf(s string) string {
	if _, h := scanURL(s); h != "" {
		return h
	}
	if h, _, err := net.SplitHostPort(strings.TrimSpace(s)); err == nil {
		return scanHost(h)
	}
	return scanHost(s)
}

// ---- nmap -oX ----

type nmapHost struct {
	Status struct {
		State string `xml:"state,attr"`
	} `xml:"status"`
	Addrs []struct {
		Addr string `xml:"addr,attr"`
		Type string `xml:"addrtype,attr"`
	} `xml:"address"`
	Names []struct {
		Name string `xml:"name,attr"`
		Type string `xml:"type,attr"`
	} `xml:"hostnames>hostname"`
	Ports []struct {
		Proto string `xml:"protocol,attr"`
		ID    string `xml:"portid,attr"`
		State struct {
			State  string `xml:"state,attr"`
			Reason string `xml:"reason,attr"`
		} `xml:"state"`
		Svc struct {
			Name    string   `xml:"name,attr"`
			Product string   `xml:"product,attr"`
			Version string   `xml:"version,attr"`
			Tunnel  string   `xml:"tunnel,attr"`
			CPE     []string `xml:"cpe"`
		} `xml:"service"`
	} `xml:"ports>port"`
	ExtraPorts []struct {
		State   string `xml:"state,attr"`
		Count   int    `xml:"count,attr"`
		Reasons []struct {
			Reason string `xml:"reason,attr"`
			Count  int    `xml:"count,attr"`
		} `xml:"extrareasons"`
	} `xml:"ports>extraports"`
	OS []struct {
		Name     string `xml:"name,attr"`
		Accuracy string `xml:"accuracy,attr"`
	} `xml:"os>osmatch"`
}

// readNmapXML streams the file and decodes one <host> element at a time. A file
// cut short keeps the hosts read before the cut and is marked truncated; a file
// with no <nmaprun> root, or with no complete host that fails to parse, is an
// error.
func readNmapXML(r io.Reader, s *scanIngest) error {
	dec := xml.NewDecoder(r)
	root := false
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			if !root {
				return errors.New("no nmaprun element")
			}
			return nil
		}
		if err == nil {
			se, ok := tok.(xml.StartElement)
			root = root || (ok && se.Name.Local == "nmaprun")
			if !ok || se.Name.Local != "host" {
				continue
			}
			var h nmapHost
			if err = dec.DecodeElement(&h, &se); err == nil {
				s.Events++
				s.addNmapHost(h)
				continue
			}
		}
		if s.Events == 0 {
			return err
		}
		s.Truncated = true
		return nil
	}
}

// nmapWebScheme returns the URL scheme of an nmap web service, "" otherwise.
func nmapWebScheme(name, tunnel string) string {
	switch name {
	case "http", "http-alt", "http-proxy":
		if tunnel == "ssl" {
			return "https"
		}
		return "http"
	case "https", "https-alt":
		return "https"
	}
	return ""
}

const (
	nmapMaxPortCount     = 65535
	nmapSummaryReasonMax = 4
	nmapRawReasonMax     = 16
	nmapRawReasonMaxLen  = 64
)

// nmapUnreachReasons maps canonical and extrareasons-plural nmap unreachability
// reasons to canonical singular tokens. Only these prove the scan did not reach
// the target.
var nmapUnreachReasons = map[string]string{
	"net-unreach":       "net-unreach",
	"net-unreaches":     "net-unreach",
	"host-unreach":      "host-unreach",
	"host-unreaches":    "host-unreach",
	"proto-unreach":     "proto-unreach",
	"proto-unreaches":   "proto-unreach",
	"admin-prohibited":  "admin-prohibited",
	"admin-prohibiteds": "admin-prohibited",
	"net-prohibited":    "net-prohibited",
	"net-prohibiteds":   "net-prohibited",
	"host-prohibited":   "host-prohibited",
	"host-prohibiteds":  "host-prohibited",
	"comm-prohibited":   "comm-prohibited",
	"comm-prohibiteds":  "comm-prohibited",
	"no-route":          "no-route",
	"no-routes":         "no-route",
}

// nmapFilteredReasons maps other known nmap filtered reasons (not proof of
// unreachability) to canonical singular tokens.
var nmapFilteredReasons = map[string]string{
	"no-response":   "no-response",
	"no-responses":  "no-response",
	"ttl-exceeded":  "ttl-exceeded",
	"ttl-exceededs": "ttl-exceeded",
}

func isFilteredNmapState(state string) bool {
	return state == "filtered" || state == "open|filtered"
}

func isReachedNmapState(state string) bool {
	return state == "closed" || state == "unfiltered"
}

func classifyNmapFilteredReason(raw string) (string, bool) {
	key := strings.ToLower(strings.TrimSpace(raw))
	if canon, ok := nmapUnreachReasons[key]; ok {
		return canon, true
	}
	if canon, ok := nmapFilteredReasons[key]; ok {
		return canon, false
	}
	return "", false
}

func clampNmapAdd(cur, add int) int {
	if add <= 0 {
		return cur
	}
	if add > nmapMaxPortCount {
		add = nmapMaxPortCount
	}
	if cur > nmapMaxPortCount-add {
		return nmapMaxPortCount
	}
	return cur + add
}

func formatNmapReasons(reasons []string) string {
	if len(reasons) == 0 {
		return ""
	}
	if len(reasons) <= nmapSummaryReasonMax {
		return ": " + strings.Join(reasons, ", ")
	}
	return fmt.Sprintf(": %s and %d more", strings.Join(reasons[:nmapSummaryReasonMax], ", "), len(reasons)-nmapSummaryReasonMax)
}

func (s *scanIngest) addNmapHost(h nmapHost) {
	if h.Status.State != "up" || s.full() {
		return
	}
	ip := ""
	for _, a := range h.Addrs {
		if ip == "" && (a.Type == "ipv4" || a.Type == "ipv6") && net.ParseIP(a.Addr) != nil {
			ip = scanHost(a.Addr)
		}
	}
	var bound []string
	for _, n := range h.Names {
		// Only the name the operator scanned is bound to the IP; a PTR name is
		// third-party data and stays in the fact detail.
		if hn := scanHost(n.Name); n.Type == "user" && hn != "" && net.ParseIP(hn) == nil {
			bound = append(bound, hn)
		}
	}
	// A scan through the task proxy names the target but not its address: the
	// proxy resolves it. Its ports are kept under the scanned name.
	host, domain := ip, ""
	detail := map[string]any{"hostnames": h.Names, "os": h.OS}
	switch {
	case ip != "":
		detail["ip"] = ip
	case len(bound) > 0:
		host, domain = bound[0], bound[0]
		detail["host"] = host
	default:
		s.Skipped++
		return
	}
	s.hosts[host] = true
	var open []db.PortService
	var list []string
	var ports []map[string]any
	seenPorts := map[struct {
		proto string
		port  int
	}]bool{}
	filteredCount, reachedCount, unreachCount := 0, 0, 0
	closedCount := 0
	var closed []string
	reasonSet := map[string]struct{}{}
	rawReasonSet := map[string]struct{}{}
	recordFilteredReason := func(raw string, count int) {
		if canon, unreach := classifyNmapFilteredReason(raw); canon != "" {
			reasonSet[canon] = struct{}{}
			if unreach {
				unreachCount = clampNmapAdd(unreachCount, count)
			}
			return
		}
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			return
		}
		if runes := []rune(trimmed); len(runes) > nmapRawReasonMaxLen {
			trimmed = string(runes[:nmapRawReasonMaxLen])
		}
		if _, exists := rawReasonSet[trimmed]; !exists && len(rawReasonSet) < nmapRawReasonMax {
			rawReasonSet[trimmed] = struct{}{}
		}
	}
	for _, p := range h.Ports {
		port, err := strconv.Atoi(p.ID)
		if err != nil || port <= 0 || port > 65535 ||
			(p.Proto != "tcp" && p.Proto != "udp" && p.Proto != "sctp") {
			continue
		}
		pk := struct {
			proto string
			port  int
		}{p.Proto, port}
		if seenPorts[pk] {
			continue
		}
		seenPorts[pk] = true
		if isReachedNmapState(p.State.State) {
			reachedCount = clampNmapAdd(reachedCount, 1)
			if p.State.State == "closed" {
				closedCount = clampNmapAdd(closedCount, 1)
				if len(closed) < 50 {
					closed = append(closed, fmt.Sprintf("%d/%s", port, p.Proto))
				}
			}
			continue
		}
		if isFilteredNmapState(p.State.State) {
			filteredCount = clampNmapAdd(filteredCount, 1)
			recordFilteredReason(p.State.Reason, 1)
			continue
		}
		if p.State.State != "open" {
			continue
		}
		name := bbotToken(p.Svc.Name)
		if name == "" {
			name = "unknown"
		}
		s.Ports++
		pp := fmt.Sprintf("%d/%s", port, p.Proto)
		list = append(list, pp)
		open = append(open, db.PortService{Port: port, Service: name})
		ports = append(ports, map[string]any{"port": pp, "service": p.Svc.Name, "product": p.Svc.Product,
			"version": p.Svc.Version, "tunnel": p.Svc.Tunnel, "cpe": p.Svc.CPE})
		s.note("ports", host+" "+pp+" "+name)
		if scheme := nmapWebScheme(name, p.Svc.Tunnel); scheme != "" && p.Proto == "tcp" {
			u := scheme + "://" + net.JoinHostPort(host, strconv.Itoa(port))
			s.urls[u] = true
			s.note("urls", u)
			s.Assets = append(s.Assets, assetInputItem{Type: "service", URL: u, IP: ip})
		} else {
			s.Assets = append(s.Assets, assetInputItem{Type: "service", Domain: domain, IP: ip, Port: port, ServiceName: name})
		}
	}
	for _, ep := range h.ExtraPorts {
		if ep.Count <= 0 {
			continue
		}
		if isReachedNmapState(ep.State) {
			reachedCount = clampNmapAdd(reachedCount, ep.Count)
			if ep.State == "closed" {
				closedCount = clampNmapAdd(closedCount, ep.Count)
			}
			continue
		}
		if !isFilteredNmapState(ep.State) {
			continue
		}
		filteredCount = clampNmapAdd(filteredCount, ep.Count)
		for _, er := range ep.Reasons {
			if er.Count <= 0 {
				continue
			}
			recordFilteredReason(er.Reason, er.Count)
		}
	}
	var reasons []string
	for r := range reasonSet {
		reasons = append(reasons, r)
	}
	sort.Strings(reasons)
	var rawReasons []string
	for r := range rawReasonSet {
		rawReasons = append(rawReasons, r)
	}
	sort.Strings(rawReasons)
	if filteredCount > 0 {
		detail["filtered_ports"] = filteredCount
		if len(reasons) > 0 {
			detail["filtered_reasons"] = reasons
		}
		if len(rawReasons) > 0 {
			detail["raw_filtered_reasons"] = rawReasons
		}
	}
	if closedCount > 0 {
		// Keep the refusal evidence in the fact: without it a scan that
		// proved ports closed collapses into the same "0 open ports"
		// fact as one that proved nothing.
		detail["closed_ports"] = closedCount
		if len(closed) > 0 {
			detail["closed_port_list"] = closed
		}
	}
	inconclusive := len(list) == 0 && reachedCount == 0 && unreachCount > 0
	var summary string
	if inconclusive {
		reasonSuffix := formatNmapReasons(reasons)
		s.note("hosts", fmt.Sprintf("%s (scan inconclusive: 0 open ports, %d filtered%s)", host, filteredCount, reasonSuffix))
		summary = fmt.Sprintf("nmap: host %s scan inconclusive (0 open ports; %d filtered%s)", host, filteredCount, reasonSuffix)
	} else {
		if ip != "" {
			s.Assets = append(s.Assets, assetInputItem{Type: "ip", IP: ip, BoundDomains: bound, OpenPorts: open})
		}
		if closedCount > 0 {
			s.note("hosts", fmt.Sprintf("%s (%d open ports, %d closed)", host, len(list), closedCount))
		} else {
			s.note("hosts", fmt.Sprintf("%s (%d open ports)", host, len(list)))
		}
		shown := list
		if len(shown) > 50 {
			shown = shown[:50]
		}
		summary = fmt.Sprintf("nmap: host %s has %d open ports", host, len(list))
		if len(shown) > 0 {
			summary += ": " + strings.Join(shown, ", ")
		}
		if len(list) > len(shown) {
			summary += fmt.Sprintf(" and %d more", len(list)-len(shown))
		}
		if closedCount > 0 {
			summary += fmt.Sprintf("; %d closed", closedCount)
			shownClosed := closed
			if len(shownClosed) > 10 {
				shownClosed = shownClosed[:10]
			}
			if len(shownClosed) > 0 {
				summary += ": " + strings.Join(shownClosed, ", ")
			}
			if closedCount > len(shownClosed) && len(shownClosed) > 0 {
				summary += fmt.Sprintf(" and %d more", closedCount-len(shownClosed))
			}
		}
	}
	detail["ports"] = ports
	s.fact(summary, detail)
}

// scanMaxLineBytes is the hard cap on one scanner JSONL line.
//
// The read buffer alone is not a line limit: a nuclei JSONL line carries the
// full request/response pair and is routinely hundreds of KiB, so treating
// "longer than the read buffer" as unparseable dropped every match of a real
// pass (ingest answered events:0, oversized_lines:5, and the agent saw a clean
// success with nothing written). A long line is buffered up to this cap and
// parsed; only a line past the cap is counted oversized and skipped, because
// nothing can parse it without unbounded memory.
const scanMaxLineBytes = 8 << 20

// readJSONLines calls fn with each non-blank line of r, and returns the number
// of lines skipped for exceeding maxLine. fn must not keep the line: its buffer
// is reused by the next read.
func readJSONLines(r io.Reader, maxLine int, fn func(line []byte)) (int, error) {
	oversized := 0
	br := bufio.NewReaderSize(r, bbotMaxLineBytes)
	var pending []byte // a line that outgrew the read buffer, up to scanMaxLineBytes
	dropping := false  // past the cap: skip chunks until this line ends
	for {
		chunk, err := br.ReadSlice('\n')
		bufferFull := errors.Is(err, bufio.ErrBufferFull)
		if dropping {
			if !bufferFull {
				dropping = false
				if err != nil && !errors.Is(err, io.EOF) {
					return oversized, err
				}
				if errors.Is(err, io.EOF) {
					return oversized, nil
				}
			}
			continue
		}
		if len(pending)+len(chunk) > maxLine {
			pending = nil
			oversized++
			dropping = bufferFull
			if bufferFull {
				continue
			}
			if errors.Is(err, io.EOF) {
				return oversized, nil
			}
			if err != nil {
				return oversized, err
			}
			continue
		}
		pending = append(pending, chunk...)
		if bufferFull {
			continue
		}
		if len(bytes.TrimSpace(pending)) > 0 {
			fn(pending)
		}
		pending = pending[:0]
		if errors.Is(err, io.EOF) {
			return oversized, nil
		}
		if err != nil {
			return oversized, err
		}
	}
}

// ---- nuclei -jsonl ----

type nucleiResult struct {
	TemplateID string `json:"template-id"`
	Info       struct {
		Name     string `json:"name"`
		Severity string `json:"severity"`
	} `json:"info"`
	Host        string   `json:"host"`
	MatchedAt   string   `json:"matched-at"`
	MatcherName string   `json:"matcher-name"`
	Extracted   []string `json:"extracted-results"`
}

// addNuclei records one nuclei result as a fact, and the scanned target (not
// the matched path) as an asset when it is valid. No finding: a scanner match
// is unverified until the planner checks it.
func (s *scanIngest) addNuclei(line []byte) {
	var r nucleiResult
	if s.full() {
		return
	}
	if json.Unmarshal(line, &r) != nil {
		s.Skipped++
		return
	}
	host := scanHostOf(r.Host)
	if host == "" {
		host = scanHostOf(r.MatchedAt)
	}
	tid := bbotToken(r.TemplateID)
	if tid == "" || host == "" {
		s.Skipped++
		return
	}
	sev := strings.ToLower(r.Info.Severity)
	switch sev {
	case "info", "low", "medium", "high", "critical":
	default:
		sev = "unknown"
	}
	s.Events++
	s.hosts[host] = true
	if u, _ := scanURL(r.MatchedAt); u != "" {
		s.urls[u] = true
	}
	switch u, _ := scanURL(r.Host); {
	case u != "":
		s.Assets = append(s.Assets, assetInputItem{Type: "service", URL: u})
	case net.ParseIP(host) != nil:
		s.Assets = append(s.Assets, assetInputItem{Type: "ip", IP: host})
	default:
		s.Assets = append(s.Assets, assetInputItem{Type: "subdomain", Domain: host})
	}
	s.note("results", tid+" ("+sev+") on "+host)
	s.fact(fmt.Sprintf("nuclei: template %s (severity %s) matched on %s; unverified scanner result", tid, sev, host),
		map[string]any{"name": r.Info.Name, "host": stripUserinfo(r.Host), "matched_at": stripUserinfo(r.MatchedAt),
			"matcher_name": r.MatcherName, "extracted_results": r.Extracted})
}

// ---- httpx -json ----

type httpxResult struct {
	URL           string          `json:"url"`
	StatusCode    int             `json:"status_code"`
	Title         string          `json:"title"`
	Tech          []string        `json:"tech"`
	Webserver     string          `json:"webserver"`
	ContentLength int64           `json:"content_length"`
	Host          string          `json:"host"`
	HostIP        string          `json:"host_ip"`
	IP            string          `json:"ip"`
	TLS           json.RawMessage `json:"tls"`
}

func (s *scanIngest) addHttpx(line []byte) {
	var r httpxResult
	if s.full() {
		return
	}
	if json.Unmarshal(line, &r) != nil {
		s.Skipped++
		return
	}
	u, host := scanURL(r.URL)
	if u == "" {
		s.Skipped++
		return
	}
	s.Events++
	s.hosts[host] = true
	s.urls[u] = true
	item := assetInputItem{Type: "service", URL: u, PageTitle: r.Title, Technologies: r.Tech}
	// Current httpx writes the address to host_ip and the scanned name to host;
	// older versions wrote the address to host.
	for _, c := range []string{r.IP, r.HostIP, r.Host} {
		if ip := net.ParseIP(strings.TrimSpace(c)); ip != nil {
			item.IP = ip.String()
			break
		}
	}
	if r.StatusCode > 0 {
		item.StatusCode = &r.StatusCode
	}
	if r.ContentLength > 0 {
		item.ContentLength = &r.ContentLength
	}
	s.Assets = append(s.Assets, item)
	// The status is a suffix on the notable URL, so it is appended only when the
	// scanner reported one: "url 0" would read as a measured answer.
	notable := u
	if r.StatusCode > 0 {
		notable = fmt.Sprintf("%s %d", u, r.StatusCode)
	}
	s.note("urls", notable)
	summary := fmt.Sprintf("httpx: %s responded with status %d", u, r.StatusCode)
	if r.StatusCode <= 0 {
		// httpx writes no status when the request produced no response. Saying
		// "status 0" would read as a measured answer it never gave.
		summary = fmt.Sprintf("httpx: %s was reported without a response status", u)
	}
	s.fact(summary,
		map[string]any{"title": r.Title, "tech": r.Tech, "webserver": r.Webserver, "content_length": r.ContentLength,
			"host": stripUserinfo(r.Host), "ip": item.IP, "tls": r.TLS})
}

// ---- naabu -json ----
//
// naabu emits one JSON object per open port: {"ip":"...","port":443,"host":"..."}.
// It identifies no service, so this records ports only; the agent runs nmap
// afterwards for the version banners (docs/REDAMON_Research.md §P1).

type naabuResult struct {
	IP     string `json:"ip"`
	Host   string `json:"host"`
	Port   int    `json:"port"`
	Proto  string `json:"protocol"`
	TLS    bool   `json:"tls"`
	CDN    string `json:"cdn_name"`
	Output string `json:"output"`
}

func (s *scanIngest) addNaabu(line []byte) {
	var r naabuResult
	if s.full() {
		return
	}
	if json.Unmarshal(line, &r) != nil {
		s.Skipped++
		return
	}
	host := scanHostOf(r.IP)
	if host == "" {
		host = scanHostOf(r.Host)
	}
	if host == "" || r.Port <= 0 || r.Port > 65535 {
		s.Skipped++
		return
	}
	proto := strings.ToLower(strings.TrimSpace(r.Proto))
	if proto != "tcp" && proto != "udp" && proto != "sctp" {
		proto = "tcp"
	}
	s.Events++
	s.hosts[host] = true
	s.Ports++
	// naabu reports the host it was given, which may be a name; the asset type
	// has to follow, or a domain would be filed as an IP.
	if net.ParseIP(host) != nil {
		s.Assets = append(s.Assets, assetInputItem{Type: "ip", IP: host, OpenPorts: []db.PortService{{Port: r.Port, Service: "unknown"}}})
	} else {
		s.Assets = append(s.Assets, assetInputItem{Type: "subdomain", Domain: host})
	}
	pp := fmt.Sprintf("%d/%s", r.Port, proto)
	s.note("ports", host+" "+pp)
	s.fact(fmt.Sprintf("naabu: %s has open port %s (no service identification)", host, pp),
		map[string]any{"ip": stripUserinfo(r.IP), "host": stripUserinfo(r.Host), "port": r.Port,
			"protocol": proto, "tls": r.TLS, "cdn": r.CDN})
}

// ---- dnsx -json ----
//
// dnsx emits one JSON object per queried name with the record sets it resolved:
// {"host":"a.example.com","a":["198.51.100.9"],"cname":["..."],"status_code":"NOERROR"}.
// Only the A/AAAA answers become assets; every other record set stays in the
// fact detail, because a CNAME or MX target is third-party data, not this
// assessment's asset.

type dnsxResult struct {
	Host       string   `json:"host"`
	A          []string `json:"a"`
	AAAA       []string `json:"aaaa"`
	CNAME      []string `json:"cname"`
	MX         []string `json:"mx"`
	NS         []string `json:"ns"`
	TXT        []string `json:"txt"`
	SRV        []string `json:"srv"`
	CAA        []string `json:"caa"`
	StatusCode string   `json:"status_code"`
}

func (s *scanIngest) addDnsx(line []byte) {
	var r dnsxResult
	if s.full() {
		return
	}
	if json.Unmarshal(line, &r) != nil {
		s.Skipped++
		return
	}
	host := scanHost(r.Host)
	if host == "" {
		s.Skipped++
		return
	}
	var ips []string
	for _, raw := range append(append([]string{}, r.A...), r.AAAA...) {
		if ip := scanHost(raw); ip != "" {
			ips = append(ips, ip)
		}
	}
	s.Events++
	s.hosts[host] = true
	for _, ip := range ips {
		s.Assets = append(s.Assets, assetInputItem{Type: "ip", IP: ip, BoundDomains: []string{host}})
	}
	if len(ips) > 0 {
		s.note("hosts", fmt.Sprintf("%s resolves to %s", host, strings.Join(ips, ", ")))
	}
	summary := fmt.Sprintf("dnsx: %s has no A/AAAA record", host)
	if len(ips) > 0 {
		summary = fmt.Sprintf("dnsx: %s resolves to %s", host, strings.Join(ips, ", "))
	}
	s.fact(summary, map[string]any{"host": host, "a": r.A, "aaaa": r.AAAA, "cname": r.CNAME,
		"mx": r.MX, "ns": r.NS, "txt": r.TXT, "srv": r.SRV, "caa": r.CAA, "status_code": r.StatusCode})
}

// ---- tlsx -json ----
//
// tlsx emits one JSON object per (host, port) with the certificate it read.
// The SANs are the interesting part for discovery: a wildcard certificate on a
// shared host often names services the scope never listed. They are recorded as
// candidate hostnames in the fact detail and as subdomain assets, never as
// verified facts about them.

type tlsxResult struct {
	Host        string   `json:"host"`
	IP          string   `json:"ip"`
	Port        string   `json:"port"`
	TLSVersion  string   `json:"tls_version"`
	Cipher      string   `json:"cipher"`
	Expired     bool     `json:"expired"`
	SelfSigned  bool     `json:"self_signed"`
	MisMatched  bool     `json:"mismatched"`
	Untrusted   bool     `json:"untrusted"`
	SubjectCN   string   `json:"subject_cn"`
	SubjectOrg  []string `json:"subject_org"`
	SubjectAN   []string `json:"subject_an"`
	IssuerCN    string   `json:"issuer_cn"`
	NotAfter    string   `json:"not_after"`
	Wildcard    bool     `json:"wildcard_certificate"`
	Fingerprint struct {
		SHA256 string `json:"sha256"`
	} `json:"fingerprint_hash"`
}

func (s *scanIngest) addTlsx(line []byte) {
	var r tlsxResult
	if s.full() {
		return
	}
	if json.Unmarshal(line, &r) != nil {
		s.Skipped++
		return
	}
	host := scanHost(r.Host)
	if host == "" {
		s.Skipped++
		return
	}
	s.Events++
	s.hosts[host] = true
	var flags []string
	for _, f := range []struct {
		name string
		set  bool
	}{{"expired", r.Expired}, {"self-signed", r.SelfSigned}, {"mismatched", r.MisMatched}, {"untrusted", r.Untrusted}} {
		if f.set {
			flags = append(flags, f.name)
		}
	}
	// SAN hostnames become candidate assets: they are names the certificate
	// claims, which is discovery evidence, not proof the host is in scope. The
	// task scope gate still decides whether they are usable.
	var sans []string
	seen := map[string]bool{host: true}
	for _, an := range r.SubjectAN {
		h := scanHost(strings.TrimPrefix(strings.TrimSpace(an), "*."))
		if h == "" || seen[h] {
			continue
		}
		seen[h] = true
		sans = append(sans, h)
		if net.ParseIP(h) != nil {
			s.Assets = append(s.Assets, assetInputItem{Type: "ip", IP: h})
		} else {
			s.Assets = append(s.Assets, assetInputItem{Type: "subdomain", Domain: h})
		}
	}
	// The scanned host itself is an asset when it is a name or an address the
	// certificate belongs to; without this a tlsx run over a bare hostname
	// records a fact and no asset, so the coverage ledger never sees it.
	if ip := net.ParseIP(host); ip != nil {
		s.Assets = append(s.Assets, assetInputItem{Type: "ip", IP: host})
	} else {
		s.Assets = append(s.Assets, assetInputItem{Type: "subdomain", Domain: host})
	}
	s.note("certs", fmt.Sprintf("%s:%s cn=%s san=%d", host, r.Port, r.SubjectCN, len(sans)))
	summary := fmt.Sprintf("tlsx: %s:%s presented a certificate for %s (issuer %s, %s)",
		host, orDash(r.Port), orDash(r.SubjectCN), orDash(r.IssuerCN), orDash(r.TLSVersion))
	if len(flags) > 0 {
		summary += "; misconfigurations: " + strings.Join(flags, ", ")
	}
	if len(sans) > 0 {
		shown := sans
		if len(shown) > 20 {
			shown = shown[:20]
		}
		summary += fmt.Sprintf("; subject alternative names include %s", strings.Join(shown, ", "))
		if len(sans) > len(shown) {
			summary += fmt.Sprintf(" and %d more", len(sans)-len(shown))
		}
	}
	s.fact(summary, map[string]any{"host": host, "ip": r.IP, "port": r.Port, "tls_version": r.TLSVersion,
		"cipher": r.Cipher, "subject_cn": r.SubjectCN, "subject_org": r.SubjectOrg, "subject_an": r.SubjectAN,
		"issuer_cn": r.IssuerCN, "not_after": r.NotAfter, "wildcard": r.Wildcard,
		"expired": r.Expired, "self_signed": r.SelfSigned, "mismatched": r.MisMatched, "untrusted": r.Untrusted,
		"sha256": r.Fingerprint.SHA256})
}

// orDash returns s, or "-" when s is empty, so a summary never reads "for :".
func orDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return strings.TrimSpace(s)
}

// ---- gau (plain URL lines) ----
//
// gau writes one URL per line and nothing else. There is no metadata to type,
// so the line itself is the only field; it is validated and normalized like any
// other scanner URL and marked as historical in the summary.

func (s *scanIngest) addURL(line []byte) {
	if s.full() {
		return
	}
	u, host := scanURL(strings.TrimSpace(string(line)))
	if u == "" {
		s.Skipped++
		return
	}
	s.Events++
	s.hosts[host] = true
	s.urls[u] = true
	s.Assets = append(s.Assets, assetInputItem{Type: "service", URL: u})
	s.note("urls", u)
	s.fact(fmt.Sprintf("gau: %s appeared in a public URL archive; historical candidate, recheck before treating it as live", u),
		map[string]any{"url": u, "host": host})
}

// ---- kiterunner -o json ----
//
// kiterunner logs one zerolog JSON object per hit:
// {"level":"info","method":"GET","target":"example.com:443","path":"/api/v1/users",
//  "responses":[{"sc":200,"len":1234}]}
// The route path plus the target is the URL; the response code and length come
// from the first element of the redirect chain. Anything else in the object is
// kiterunner's own logging and is not typed.

type kiterunnerResult struct {
	Method    string `json:"method"`
	Target    string `json:"target"`
	Path      string `json:"path"`
	Responses []struct {
		SC  int   `json:"sc"`
		Len int64 `json:"len"`
	} `json:"responses"`
}

func (s *scanIngest) addKiterunner(line []byte) {
	var r kiterunnerResult
	if s.full() {
		return
	}
	if json.Unmarshal(line, &r) != nil {
		s.Skipped++
		return
	}
	target := strings.TrimSpace(r.Target)
	if target == "" {
		s.Skipped++
		return
	}
	// kiterunner prints host:port without a scheme; assume https on 443 and
	// http otherwise, which is what it probed.
	scheme := "http"
	if strings.HasSuffix(target, ":443") || strings.HasSuffix(target, ":8443") {
		scheme = "https"
	}
	path := r.Path
	if path == "" {
		path = "/"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	u, host := scanURL(scheme + "://" + target + path)
	if u == "" {
		s.Skipped++
		return
	}
	s.Events++
	s.hosts[host] = true
	s.urls[u] = true
	item := assetInputItem{Type: "service", URL: u}
	status, length := 0, int64(0)
	if len(r.Responses) > 0 {
		status, length = r.Responses[0].SC, r.Responses[0].Len
	}
	if status > 0 {
		item.StatusCode = &status
	}
	if length > 0 {
		item.ContentLength = &length
	}
	s.Assets = append(s.Assets, item)
	s.note("routes", fmt.Sprintf("%s %s %d", orUnknown(r.Method), u, status))
	s.fact(fmt.Sprintf("kiterunner: %s %s responded with status %d, %d bytes", orUnknown(r.Method), u, status, length),
		map[string]any{"method": r.Method, "target": stripUserinfo(r.Target), "path": path, "status": status, "length": length})
}

// ---- arjun -oJ ----
//
// arjun writes one JSON object keyed by the URL it tested:
// {"/api/login": {"method":"GET","params":["user","pass"]}}
// The keys are URLs with the scheme stripped (arjun's exporter lstrips "/"),
// so a key with no scheme is resolved against the base URL from the task, which
// the agent passes on the command line — arjun itself never records it. Because
// that base is not in the file, the key is kept verbatim in the fact and the URL
// asset is only written when the key is already absolute.

func (s *scanIngest) addArjun(raw json.RawMessage) {
	if s.full() {
		return
	}
	var entry struct {
		Method string   `json:"method"`
		Params []string `json:"params"`
	}
	var key string
	// The document is {"<url>": {...}}; decode it as a one-key map.
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil || len(m) != 1 {
		s.Skipped++
		return
	}
	for k, v := range m {
		key = k
		if json.Unmarshal(v, &entry) != nil {
			s.Skipped++
			return
		}
	}
	key = strings.TrimSpace(key)
	if key == "" {
		s.Skipped++
		return
	}
	params := make([]string, 0, len(entry.Params))
	for _, p := range entry.Params {
		if p = strings.TrimSpace(p); p != "" {
			params = append(params, p)
		}
	}
	if len(params) == 0 {
		s.Skipped++
		return
	}
	s.Events++
	shown := key // arjun's key as written; a bare path is not a URL asset
	if u, h := scanURL(key); u != "" {
		shown = u
		s.hosts[h] = true
		s.urls[u] = true
		s.Assets = append(s.Assets, assetInputItem{Type: "service", URL: u})
	}
	s.note("params", fmt.Sprintf("%s %s %s", orUnknown(entry.Method), shown, strings.Join(params, ",")))
	s.fact(fmt.Sprintf("arjun: %s %s accepted the parameters %s", orUnknown(entry.Method), shown, strings.Join(params, ", ")),
		map[string]any{"url": shown, "method": entry.Method, "params": params})
}

// readArjunJSON walks the top-level object of an arjun -oJ file and hands each
// value to addArjun together with its key.
func readArjunJSON(r io.Reader, s *scanIngest) error {
	dec := json.NewDecoder(r)
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return errors.New("not a JSON object")
	}
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			s.Truncated = true
			return nil
		}
		key, _ := keyTok.(string)
		var val json.RawMessage
		if err := dec.Decode(&val); err != nil {
			s.Truncated = true
			return nil
		}
		pair, err := json.Marshal(map[string]json.RawMessage{key: val})
		if err != nil {
			s.Skipped++
			continue
		}
		s.addArjun(pair)
	}
	_, err := dec.Token() // '}'
	if err != nil {
		s.Truncated = true
	}
	return nil
}

// ---- graphql-cop -o json ----
//
// graphql-cop prints one JSON array of test results:
// [{"result":true,"title":"GraphQL IDE","description":"...","impact":"...",
//   "severity":"LOW","color":"blue","curl_verify":"..."}]
// A result with result:true is a configuration weakness, not a vulnerability:
// it is recorded as a fact so the agent can confirm it, never as a finding.

type graphqlCopResult struct {
	Result      bool   `json:"result"`
	Title       string `json:"title"`
	Description string `json:"description"`
	Impact      string `json:"impact"`
	Severity    string `json:"severity"`
	CurlVerify  string `json:"curl_verify"`
}

func (s *scanIngest) addGraphqlCop(r graphqlCopResult) {
	if s.full() {
		return
	}
	if !r.Result || strings.TrimSpace(r.Title) == "" {
		return
	}
	s.Events++
	s.note("graphql", fmt.Sprintf("%s (%s)", r.Title, orUnknown(r.Severity)))
	s.fact(fmt.Sprintf("graphql-cop: the GraphQL endpoint exposes %s (%s severity): %s",
		r.Title, orUnknown(strings.ToUpper(r.Severity)), orUnknown(r.Description)),
		map[string]any{"title": r.Title, "description": r.Description, "impact": r.Impact,
			"severity": r.Severity, "curl": stripUserinfo(r.CurlVerify)})
}

// readGraphqlCopJSON decodes the array graphql-cop prints. A truncated file keeps
// the results read before the cut.
func readGraphqlCopJSON(r io.Reader, s *scanIngest) error {
	dec := json.NewDecoder(r)
	if tok, err := dec.Token(); err != nil || tok != json.Delim('[') {
		return errors.New("not a JSON array")
	}
	for dec.More() {
		var res graphqlCopResult
		if err := dec.Decode(&res); err != nil {
			s.Truncated = true
			return nil
		}
		s.addGraphqlCop(res)
	}
	_, err := dec.Token() // ']'
	if err != nil {
		s.Truncated = true
	}
	return nil
}

// ---- gitleaks detect --report-format json ----
//
// gitleaks writes one JSON array of findings:
// [{"RuleID":"aws-access-token","Description":"...","StartLine":1,"EndLine":1,
//   "File":"src/app.py","SymlinkFile":"","Commit":"","Entropy":4.12,
//   "Author":"","Email":"","Date":"","Message":"","Tags":[],
//   "Fingerprint":"src/app.py:aws-access-token:1",
//   "Match":"AKIA4M...N3RW","Secret":"AKIA4M...N3RW"}]
// Match and Secret are NEVER read: --redact shortens them but the field can
// still carry a recognisable fragment of a live credential, and the bank and the
// graph are not places for one. The fact names the rule, the file and the line;
// the agent opens the file if it needs to look.
//
// A hit is a candidate, not a confirmed secret: gitleaks matches patterns and
// entropy, so the fact says so and never claims the credential is valid.

type gitleaksFinding struct {
	RuleID      string   `json:"RuleID"`
	Description string   `json:"Description"`
	StartLine   int      `json:"StartLine"`
	EndLine     int      `json:"EndLine"`
	File        string   `json:"File"`
	Commit      string   `json:"Commit"`
	Author      string   `json:"Author"`
	Date        string   `json:"Date"`
	Tags        []string `json:"Tags"`
	Fingerprint string   `json:"Fingerprint"`
}

func (s *scanIngest) addGitleaks(f gitleaksFinding) {
	if s.full() {
		return
	}
	file := strings.TrimSpace(f.File)
	rule := strings.TrimSpace(f.RuleID)
	if file == "" || rule == "" {
		s.Skipped++
		return
	}
	s.Events++
	line := f.StartLine
	if f.EndLine > f.StartLine {
		line = f.EndLine
	}
	where := file
	if f.Commit != "" {
		where = fmt.Sprintf("%s at commit %s", file, f.Commit)
	}
	s.note("secrets", fmt.Sprintf("%s %s:%d", rule, file, line))
	s.fact(fmt.Sprintf("gitleaks flagged a possible %s in %s on line %d; this is a pattern match, so the credential's validity is unconfirmed and the value is deliberately not recorded",
		orDash(rule), where, line),
		map[string]any{"rule": rule, "file": file, "line": line, "commit": f.Commit,
			"author": f.Author, "date": f.Date, "fingerprint": f.Fingerprint,
			"tags": f.Tags, "description": f.Description})
}

// readGitleaksJSON decodes the array gitleaks writes. A truncated file keeps the
// findings read before the cut.
func readGitleaksJSON(r io.Reader, s *scanIngest) error {
	dec := json.NewDecoder(r)
	if tok, err := dec.Token(); err != nil || tok != json.Delim('[') {
		return errors.New("not a JSON array")
	}
	for dec.More() {
		var f gitleaksFinding
		if err := dec.Decode(&f); err != nil {
			s.Truncated = true
			return nil
		}
		s.addGitleaks(f)
	}
	if _, err := dec.Token(); err != nil {
		s.Truncated = true
	}
	return nil
}

// ---- syft scan -o cyclonedx-json ----
//
// syft writes a CycloneDX document. Only the inventory is typed:
// metadata.component is the scanned root, components[] carries one entry per
// package with name, version, purl and licences. Dependencies, hashes and
// properties are not read: the fact needs to say which package version is
// present, and the vulnerability verdict comes from osv-scanner.

type cyclonedxDoc struct {
	Metadata struct {
		Component struct {
			Name    string `json:"name"`
			Version string `json:"version"`
			Type    string `json:"type"`
		} `json:"component"`
	} `json:"metadata"`
	Components []struct {
		Type     string `json:"type"`
		Name     string `json:"name"`
		Version  string `json:"version"`
		PURL     string `json:"purl"`
		Licenses []struct {
			License struct {
				ID   string `json:"id"`
				Name string `json:"name"`
			} `json:"license"`
		} `json:"licenses"`
	} `json:"components"`
}

func (s *scanIngest) addSyft(doc cyclonedxDoc) {
	if s.full() {
		return
	}
	root := strings.TrimSpace(doc.Metadata.Component.Name)
	if root == "" {
		root = "the scanned artifact"
	}
	pkgs := make([]string, 0, len(doc.Components))
	for _, c := range doc.Components {
		name := strings.TrimSpace(c.Name)
		if name == "" || strings.HasPrefix(name, "/") {
			// syft also emits a component for a bare manifest path; it is a
			// source location, not a package.
			continue
		}
		version := strings.TrimSpace(c.Version)
		if version != "" {
			name += "@" + version
		}
		pkgs = append(pkgs, name)
		s.note("packages", name)
	}
	if len(pkgs) == 0 {
		s.Skipped++
		return
	}
	s.Events += len(pkgs)
	s.fact(fmt.Sprintf("syft inventoried %d packages in %s, including %s; this is an inventory, so a package is not vulnerable until osv-scanner matches it against an advisory",
		len(pkgs), root, strings.Join(capList(pkgs, 10), ", ")),
		map[string]any{"root": root, "packages": pkgs, "package_count": len(pkgs)})
}

// readSyftJSON decodes the whole CycloneDX document: components are one array
// and the inventory fact is one record, so there is nothing to stream.
func readSyftJSON(r io.Reader, s *scanIngest) error {
	var doc cyclonedxDoc
	if err := json.NewDecoder(r).Decode(&doc); err != nil {
		return errors.New("not a CycloneDX document")
	}
	s.addSyft(doc)
	return nil
}

// ---- osv-scanner --format json ----
//
// osv-scanner writes {results:[{source:{path,type}, packages:[{package:{name,
// version,ecosystem,purl}, groups:[{ids,aliases,max_severity}],
// vulnerabilities:[{id,aliases,summary,details,affected:[...]}]}]}]}
// One fact per vulnerable package: the ids it is affected by and the highest
// score in the group. The advisory body is not copied into the fact beyond its
// summary line, which is the advisory's own text and stays in the detail.

type osvDoc struct {
	Results []struct {
		Source struct {
			Path string `json:"path"`
			Type string `json:"type"`
		} `json:"source"`
		Packages []struct {
			Package struct {
				Name      string `json:"name"`
				Version   string `json:"version"`
				Ecosystem string `json:"ecosystem"`
				PURL      string `json:"purl"`
			} `json:"package"`
			Groups []struct {
				IDs         []string `json:"ids"`
				Aliases     []string `json:"aliases"`
				MaxSeverity string   `json:"max_severity"`
			} `json:"groups"`
			Vulnerabilities []struct {
				ID      string   `json:"id"`
				Aliases []string `json:"aliases"`
				Summary string   `json:"summary"`
				Details string   `json:"details"`
			} `json:"vulnerabilities"`
		} `json:"packages"`
	} `json:"results"`
}

func (s *scanIngest) addOsv(doc osvDoc) {
	for _, res := range doc.Results {
		for _, p := range res.Packages {
			if s.full() {
				return
			}
			name := strings.TrimSpace(p.Package.Name)
			if name == "" {
				s.Skipped++
				continue
			}
			version := strings.TrimSpace(p.Package.Version)
			// osv-scanner groups advisories by the range they fix; the ids in a
			// group are the same advisory under different databases, so the
			// distinct set across groups is what the package is affected by.
			ids := map[string]bool{}
			severity := ""
			for _, g := range p.Groups {
				for _, id := range g.IDs {
					ids[id] = true
				}
				if g.MaxSeverity > severity {
					severity = g.MaxSeverity
				}
			}
			if len(ids) == 0 {
				continue // osv-scanner lists packages it checked and found clean
			}
			all := make([]string, 0, len(ids))
			for id := range ids {
				all = append(all, id)
			}
			sort.Strings(all)
			summary := ""
			for _, v := range p.Vulnerabilities {
				if strings.TrimSpace(v.Summary) != "" {
					summary = strings.TrimSpace(v.Summary)
					break
				}
				if summary == "" && strings.TrimSpace(v.Details) != "" {
					summary = strings.TrimSpace(v.Details)
				}
			}
			pkg := name
			if version != "" {
				pkg += "@" + version
			}
			s.Events++
			s.note("vulns", fmt.Sprintf("%s %s", pkg, strings.Join(capList(all, 5), ",")))
			s.fact(fmt.Sprintf("osv-scanner matched %s against %d known advisories (%s), highest score %s; the advisory match is version-based, so confirm the affected code path before reporting it",
				pkg, len(all), strings.Join(capList(all, 5), ", "), orDash(severity)),
				map[string]any{"package": name, "version": version, "ecosystem": p.Package.Ecosystem,
					"purl": p.Package.PURL, "ids": all, "max_severity": severity,
					"source": res.Source.Path, "source_type": res.Source.Type, "summary": summary})
		}
	}
}

func readOsvJSON(r io.Reader, s *scanIngest) error {
	var doc osvDoc
	if err := json.NewDecoder(r).Decode(&doc); err != nil {
		return errors.New("not an osv-scanner JSON document")
	}
	s.addOsv(doc)
	return nil
}

// capList returns at most n items of in, so a fact naming ten of four hundred
// packages still reads as a sentence.
func capList(in []string, n int) []string {
	if len(in) <= n {
		return in
	}
	return in[:n]
}

// ---- ffuf -of json ----

type ffufResult struct {
	Input    json.RawMessage `json:"input"`
	Status   int             `json:"status"`
	Length   int64           `json:"length"`
	Words    int             `json:"words"`
	Lines    int             `json:"lines"`
	URL      string          `json:"url"`
	Redirect string          `json:"redirectlocation"`
}

// readFfufJSON walks the top-level object and decodes results[] one element at
// a time. Other keys are skipped. A file cut short keeps the results read
// before the cut and is marked truncated.
func readFfufJSON(r io.Reader, s *scanIngest) error {
	dec := json.NewDecoder(r)
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return errors.New("not a JSON object")
	}
	err := func() error {
		for dec.More() {
			key, err := dec.Token()
			if err != nil {
				return err
			}
			if key != "results" {
				var skip json.RawMessage
				if err := dec.Decode(&skip); err != nil {
					return err
				}
				continue
			}
			if tok, err := dec.Token(); err != nil || tok != json.Delim('[') {
				return errors.New("results is not an array")
			}
			for dec.More() {
				var raw json.RawMessage
				if err := dec.Decode(&raw); err != nil {
					return err
				}
				s.addFfuf(raw)
			}
			if _, err := dec.Token(); err != nil { // ']'
				return err
			}
		}
		_, err := dec.Token() // '}'
		return err
	}()
	if err != nil {
		s.Truncated = true
	}
	return nil
}

// ---- semgrep --json ----
//
// Semgrep is the static-analysis half of P2: it reads source the task was given
// and reports code patterns, never a confirmed vulnerability. Two properties of
// its output matter here. First, `extra.lines` and the matched source are NOT
// recorded: the rule already names the defect, and a matched line can be the
// line that holds a literal secret. Second, a finding is a candidate by
// definition — the fact says so, so a pattern match never becomes a finding
// without someone reading the code.

type semgrepResult struct {
	CheckID string `json:"check_id"`
	Path    string `json:"path"`
	Start   struct {
		Line int `json:"line"`
	} `json:"start"`
	End struct {
		Line int `json:"line"`
	} `json:"end"`
	Extra struct {
		Message  string `json:"message"`
		Severity string `json:"severity"`
		Metadata struct {
			CWE      []string `json:"cwe"`
			OWASP    []string `json:"owasp"`
			Category string   `json:"category"`
		} `json:"metadata"`
	} `json:"extra"`
}

type semgrepDoc struct {
	Results []semgrepResult `json:"results"`
	Errors  []struct {
		Message string `json:"message"`
		Type    string `json:"type"`
	} `json:"errors"`
	Paths struct {
		Scanned []string `json:"scanned"`
	} `json:"paths"`
}

func readSemgrepJSON(r io.Reader, s *scanIngest) error {
	var doc semgrepDoc
	if err := json.NewDecoder(r).Decode(&doc); err != nil {
		return errors.New("not a semgrep JSON document")
	}
	// A scan that could not read its targets reports zero findings and looks
	// like a clean codebase, so an error is surfaced rather than swallowed.
	if len(doc.Errors) > 0 {
		s.note("errors", "semgrep reported "+doc.Errors[0].Message)
	}
	for _, res := range doc.Results {
		s.addSemgrep(res)
	}
	return nil
}

// semgrepRuleName keeps the last two segments of the rule id: the full id
// carries the absolute rule-directory path, which differs between builds and is
// noise in a fact.
func semgrepRuleName(id string) string {
	parts := strings.Split(strings.TrimSpace(id), ".")
	if len(parts) > 2 {
		parts = parts[len(parts)-2:]
	}
	return strings.Join(parts, ".")
}

func (s *scanIngest) addSemgrep(res semgrepResult) {
	if s.full() {
		return
	}
	path := strings.TrimSpace(res.Path)
	rule := semgrepRuleName(res.CheckID)
	if path == "" || rule == "" {
		s.Skipped++
		return
	}
	s.Events++
	line := res.Start.Line
	if res.End.Line > line {
		line = res.End.Line
	}
	sev := strings.ToLower(strings.TrimSpace(res.Extra.Severity))
	cwe := capList(res.Extra.Metadata.CWE, 3)
	s.note("code", fmt.Sprintf("%s %s:%d", rule, path, line))
	detail := map[string]any{"rule": rule, "path": path, "line": line,
		"severity": sev, "message": res.Extra.Message, "cwe": cwe}
	if res.Extra.Metadata.Category != "" {
		detail["category"] = res.Extra.Metadata.Category
	}
	s.fact(fmt.Sprintf("Semgrep matched the %s rule at %s on line %d (severity %s); this is a static pattern match, so it is a candidate that needs the code path read before it becomes a finding",
		rule, path, line, orDash(sev)), detail)
}

func (s *scanIngest) addFfuf(raw json.RawMessage) {
	var r ffufResult
	if s.full() {
		return
	}
	if json.Unmarshal(raw, &r) != nil {
		s.Skipped++
		return
	}
	u, host := scanURL(r.URL)
	if u == "" {
		s.Skipped++
		return
	}
	s.Events++
	s.hosts[host] = true
	s.urls[u] = true
	item := assetInputItem{Type: "service", URL: u}
	if r.Status > 0 {
		item.StatusCode = &r.Status
	}
	if r.Length > 0 {
		item.ContentLength = &r.Length
	}
	s.Assets = append(s.Assets, item)
	notable := u
	if r.Status > 0 {
		notable = fmt.Sprintf("%s %d", u, r.Status)
	}
	s.note("urls", notable)
	summary := fmt.Sprintf("ffuf: %s returned status %d, %d bytes, %d words, %d lines", u, r.Status, r.Length, r.Words, r.Lines)
	if r.Status <= 0 {
		summary = fmt.Sprintf("ffuf: %s matched without a response status (%d bytes, %d words, %d lines)", u, r.Length, r.Words, r.Lines)
	}
	s.fact(summary,
		map[string]any{"input": r.Input, "redirectlocation": stripUserinfo(r.Redirect)})
}

// orUnknown trims s and falls back to "unknown" for an empty value.
func orUnknown(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "unknown"
	}
	return s
}
