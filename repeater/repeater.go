// Package repeater — the manual replay kernel: faithful raw-request replay (written straight to
// TCP), evidence page rendering and Chromium screenshots. Shared by the server API (the toolbox
// Repeater page) and the agent tools. The screenshot borrows replayd's timestamped-evidence idea
// (Beijing-time panel + response Date header + capture time) without depending on a separate
// replayd service: this package renders the evidence page as HTML and the platform's own Chromium
// captures it.
package repeater

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"crypto/tls"
	"fmt"
	"html"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// maxBodyBytes caps the decompressed body (8MB).
const maxBodyBytes = 8 << 20

// Options holds the options for one replay.
type Options struct {
	ForceHTTPS     bool // force the target scheme to https, except in the request line and Host
	FollowRedirect bool // follow 3xx automatically (at most 5 hops, method downgraded to GET)
	MaxBodyKB      int  // response body truncation cap (KB)
	TimeoutSec     int  // overall connect + read timeout
}

// Hop records one request/response pair (more than one when redirects are followed).
type Hop struct {
	RequestSent string `json:"request_sent"` // the raw request actually sent (after Connection: close was added)
	StatusLine  string `json:"status_line"`
	Headers     string `json:"headers"`
	Body        string `json:"body"`
	ElapsedMS   int64  `json:"elapsed_ms"`
	Err         string `json:"err,omitempty"`
}

// Result is the complete outcome of one replay.
type Result struct {
	Scheme  string `json:"scheme"`
	Host    string `json:"host"`
	Port    int    `json:"port"`
	Hops    []Hop  `json:"hops"`
	Final   Hop    `json:"final"` // the final hop (equivalent to hops[len-1])
	TotalMS int64  `json:"total_ms"`
}

// DefaultOptions returns options matching the UI defaults.
func DefaultOptions() Options {
	return Options{FollowRedirect: true, MaxBodyKB: 1024, TimeoutSec: 30}
}

// NormalizeRaw tidies a raw request: LF→CRLF, drop leading blank lines; returns the tidied text.
func NormalizeRaw(raw string) string {
	raw = strings.ReplaceAll(raw, "\r\n", "\n")
	raw = strings.ReplaceAll(raw, "\r", "\n")
	raw = strings.TrimLeft(raw, "\n")
	return strings.ReplaceAll(raw, "\n", "\r\n")
}

// Target parses the destination from the raw request (Host header first, adding Host: when absent — the request must be sendable as-is).
func Target(raw string, forceHTTPS bool) (scheme, host string, port int, err error) {
	scheme = "http"
	port = 80
	head, _, _ := strings.Cut(raw, "\r\n\r\n")
	headLines := strings.Split(head, "\r\n")
	if len(headLines) == 0 || !strings.Contains(headLines[0], " ") {
		return "", "", 0, fmt.Errorf("invalid request line (expected METHOD PATH HTTP/x.x)")
	}
	reqLine := strings.Fields(headLines[0])
	if len(reqLine) >= 2 {
		if strings.HasPrefix(reqLine[1], "https://") {
			scheme = "https"
		}
	}
	for _, l := range headLines[1:] {
		if strings.HasPrefix(strings.ToLower(l), "host:") {
			h := strings.TrimSpace(strings.SplitN(l, ":", 2)[1])
			if strings.Contains(h, ":") {
				hp := strings.SplitN(h, ":", 2)
				host = strings.TrimSpace(hp[0])
				if n, e := strconv.Atoi(strings.TrimSpace(hp[1])); e == nil {
					port = n
				}
			} else {
				host = strings.TrimSpace(h)
			}
			break
		}
	}
	if host == "" {
		return "", "", 0, fmt.Errorf("the request has no Host header")
	}
	if forceHTTPS {
		scheme = "https"
	}
	if scheme == "https" && port == 80 {
		port = 443
	}
	return scheme, host, port, nil
}

// sendOnce connects to the target, writes the raw bytes and reads the response (adapting to
// Content-Length/chunked/EOF, with total bytes capped by maxBodyKB).
func sendOnce(ctx context.Context, scheme, host string, port int, raw []byte, timeout time.Duration, maxBody int) (status, headers, body string, elapsed int64, err error) {
	start := time.Now()
	var conn net.Conn
	dialer := &net.Dialer{Timeout: timeout}
	if scheme == "https" {
		conn, err = tls.DialWithDialer(dialer, "tcp", net.JoinHostPort(host, strconv.Itoa(port)),
			&tls.Config{InsecureSkipVerify: true, ServerName: host}) // pentest replay: certificate chain is not verified
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	}
	if err != nil {
		return "", "", "", 0, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	// Stop watcher: a ctx cancellation drops the connection at once (so a blocked read exits too)
	stopClose := make(chan struct{})
	defer close(stopClose)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.SetDeadline(time.Now())
			_ = conn.Close()
		case <-stopClose:
		}
	}()
	if _, err = conn.Write(raw); err != nil {
		return "", "", "", time.Since(start).Milliseconds(), err
	}
	buf := make([]byte, 32*1024)
	var all bytes.Buffer
	for {
		n, e := conn.Read(buf)
		if n > 0 {
			all.Write(buf[:n])
			if all.Len() >= maxBody {
				all.Truncate(maxBody)
				break
			}
		}
		if e != nil {
			break // EOF or timeout: the response holds everything that was available
		}
	}
	elapsed = time.Since(start).Milliseconds()
	out := all.Bytes()
	sep := bytes.Index(out, []byte("\r\n\r\n"))
	if sep < 0 {
		return "", string(out), "", elapsed, nil
	}
	head := string(out[:sep])
	rest := out[sep+4:]
	lines := strings.SplitN(head, "\r\n", 2)
	status = lines[0]
	if len(lines) > 1 {
		headers = lines[1]
	}
	// simple chunked restore: more readable once decoded
	if strings.Contains(strings.ToLower(headers), "transfer-encoding: chunked") {
		rest = dechunk(rest)
	}
	rest = decompress(headers, rest)
	body = string(rest)
	return status, headers, body, elapsed, nil
}

// decompress restores a gzip/deflate body per the Content-Encoding header (for display; returned as-is on failure).
func decompress(headers string, body []byte) []byte {
	enc := ""
	for _, l := range strings.Split(headers, "\r\n") {
		if strings.HasPrefix(strings.ToLower(l), "content-encoding:") {
			enc = strings.ToLower(strings.TrimSpace(strings.SplitN(l, ":", 2)[1]))
		}
	}
	switch enc {
	case "gzip":
		zr, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			return body
		}
		out, err := io.ReadAll(io.LimitReader(zr, int64(maxBodyBytes)))
		if err != nil {
			return body
		}
		return out
	case "deflate":
		zr := flate.NewReader(bytes.NewReader(body))
		out, err := io.ReadAll(io.LimitReader(zr, int64(maxBodyBytes)))
		if err != nil || len(out) == 0 {
			zr2, zerr := zlib.NewReader(bytes.NewReader(body))
			if zerr != nil {
				return body
			}
			out2, err2 := io.ReadAll(io.LimitReader(zr2, int64(maxBodyBytes)))
			if err2 != nil {
				return body
			}
			return out2
		}
		return out
	default:
		return body
	}
}

// dechunk restores a chunked body per RFC2616 (best effort, tolerates truncation).
func dechunk(b []byte) []byte {
	var out bytes.Buffer
	for len(b) > 0 {
		nl := bytes.Index(b, []byte("\r\n"))
		if nl < 0 {
			out.Write(b)
			break
		}
		sizeHex := strings.TrimSpace(string(b[:nl]))
		if i := strings.IndexByte(sizeHex, ';'); i >= 0 {
			sizeHex = sizeHex[:i]
		}
		size, err := strconv.ParseInt(sizeHex, 16, 64)
		if err != nil || size < 0 {
			out.Write(b) // not chunked, return as-is
			break
		}
		b = b[nl+2:]
		if size == 0 {
			break
		}
		if int64(len(b)) < size {
			out.Write(b)
			break
		}
		out.Write(b[:size])
		b = b[size:]
		if bytes.HasPrefix(b, []byte("\r\n")) {
			b = b[2:]
		}
	}
	return out.Bytes()
}

// Send replays the raw request faithfully (adding Connection: close so the response tail can be
// read), optionally following redirects. Returns every hop plus the final-hop detail.
func Send(raw string, opt Options) (*Result, error) {
	return SendCtx(context.Background(), raw, opt)
}

// SendCtx is Send but cancellable via ctx (the stop button): cancellation drops the underlying connection immediately.
func SendCtx(ctx context.Context, raw string, opt Options) (*Result, error) {
	if opt.MaxBodyKB <= 0 {
		opt.MaxBodyKB = 1024
	}
	if opt.TimeoutSec <= 0 {
		opt.TimeoutSec = 30
	}
	timeout := time.Duration(opt.TimeoutSec) * time.Second
	raw = NormalizeRaw(raw)
	res := &Result{}
	current := raw
	var curScheme, curHost string
	var curPort int
	for hop := 0; hop < 6; hop++ {
		var scheme, host string
		var port int
		var err error
		if hop == 0 {
			scheme, host, port, err = Target(current, opt.ForceHTTPS)
			if err != nil {
				return res, err
			}
		} else {
			scheme, host, port = curScheme, curHost, curPort
		}
		res.Scheme, res.Host, res.Port = scheme, host, port
		// add close when Connection is not explicit, so the full response can be read to EOF
		b := []byte(current)
		if !strings.Contains(strings.ToLower(current), "connection:") {
			if i := bytes.Index(b, []byte("\r\n\r\n")); i >= 0 {
				b = append(b[:i], append([]byte("\r\nConnection: close"), b[i:]...)...)
			}
		}
		var h Hop
		h.RequestSent = string(b)
		st, hd, bd, el, serr := sendOnce(ctx, scheme, host, port, b, timeout, opt.MaxBodyKB*1024)
		h.StatusLine, h.Headers, h.Body, h.ElapsedMS = st, hd, bd, el
		if serr != nil {
			h.Err = serr.Error()
		}
		res.Hops = append(res.Hops, h)
		res.Final = h
		res.TotalMS += h.ElapsedMS
		if err := ctx.Err(); err != nil {
			return res, err
		}
		if !opt.FollowRedirect || h.Err != "" {
			break
		}
		if !strings.HasPrefix(h.StatusLine, "HTTP/1.") || !strings.ContainsAny(h.StatusLine[:13], "3") {
			break // not 3xx
		}
		loc := headerValue(h.Headers, "Location")
		if loc == "" {
			break
		}
		next, ns, nh, np, err := redirectRaw(current, scheme, host, port, loc)
		if err != nil {
			break
		}
		current = next
		curScheme, curHost, curPort = ns, nh, np
	}
	return res, nil
}

func headerValue(headers, name string) string {
	for _, l := range strings.Split(headers, "\r\n") {
		if strings.HasPrefix(strings.ToLower(l), strings.ToLower(name)+":") {
			return strings.TrimSpace(strings.SplitN(l, ":", 2)[1])
		}
	}
	return ""
}

// redirectRaw builds the next hop from Location (cross-origin rewrites Host, method downgraded to GET).
func redirectRaw(prev string, prevScheme, prevHost string, prevPort int, location string) (string, string, string, int, error) {
	u, err := url.Parse(location)
	if err != nil {
		return "", "", "", 0, err
	}
	scheme, host, port := prevScheme, prevHost, prevPort
	if u.IsAbs() {
		scheme = u.Scheme
		host = u.Hostname()
		port = 80
		if scheme == "https" {
			port = 443
		}
		if u.Port() != "" {
			port, _ = strconv.Atoi(u.Port())
		}
	}
	path := u.RequestURI()
	if path == "" {
		path = "/"
	}
	// the request line becomes the absolute path; the body is dropped (30x following downgrades to GET per spec)
	lines := strings.Split(prev, "\r\n")
	req := strings.Fields(lines[0])
	if len(req) == 0 {
		return "", "", "", 0, fmt.Errorf("the original request line is invalid")
	}
	method := "GET"
	if req[0] == "HEAD" {
		method = "HEAD"
	}
	var body string
	if idx := strings.Index(prev, "\r\n\r\n"); idx >= 0 {
		body = prev[idx+4:]
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "%s %s HTTP/1.1\r\n", method, path)
	inHost := false
	for _, l := range lines[1:] {
		ll := strings.ToLower(l)
		if strings.HasPrefix(ll, "host:") {
			if port == 80 && scheme == "http" || port == 443 && scheme == "https" {
				fmt.Fprintf(&sb, "Host: %s\r\n", host)
			} else {
				fmt.Fprintf(&sb, "Host: %s:%d\r\n", host, port)
			}
			inHost = true
			continue
		}
		if strings.HasPrefix(ll, "content-length:") || strings.HasPrefix(ll, "transfer-encoding:") {
			continue // the body was dropped with the 30x
		}
		sb.WriteString(l + "\r\n")
	}
	if !inHost {
		fmt.Fprintf(&sb, "Host: %s\r\n", host)
	}
	_ = body
	sb.WriteString("\r\n")
	return sb.String(), scheme, host, port, nil
}

// --- Evidence page rendering + screenshot ---

// EvidenceInput carries what the timestamped evidence page needs.
type EvidenceInput struct {
	RawSent  string // the request actually sent
	Response string // status line + headers + body (already truncated)
	Target   string
	Note     string // purpose of the record / note
	Capture  time.Time
}

// RenderEvidenceHTML renders the three-column evidence page (request | response | time panel) and returns HTML.
// The time panel borrows replayd: Beijing time + the server Date header + local capture time + target and note.
func RenderEvidenceHTML(in EvidenceInput) string {
	loc := time.FixedZone("CST", 8*3600)
	now := in.Capture.In(loc)
	serverDate := headerValueAll(in.Response, "Date")
	respHead, respBody := splitResponse(in.Response)
	return fmt.Sprintf(`<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<style>
 body{margin:0;background:#0b0f14;color:#e5e7eb;font:13px/1.6 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
 header{display:flex;justify-content:space-between;align-items:center;padding:10px 16px;border-bottom:1px solid #1f2a37}
 header .t{font-size:16px;font-weight:700;color:#34d399}
 main{display:flex;gap:1px;background:#1f2a37;height:calc(100vh-49px)}
 .col{flex:1;min-width:0;background:#0b0f14;display:flex;flex-direction:column}
 .col h2{margin:0;padding:8px 12px;font-size:12px;color:#93c5fd;border-bottom:1px solid #1f2a37;background:#0d1420}
 pre{flex:1;margin:0;padding:12px;overflow:hidden;white-space:pre-wrap;word-break:break-all;color:#d1d5db}
 .panel{padding:14px 16px;font-family:ui-sans-serif,system-ui,sans-serif}
 .panel b{color:#34d399}
 .kv{margin:6px 0}
 .kv span{color:#94a3b8;display:inline-block;width:120px}
 .big{font-size:26px;color:#fbbf24;margin:8px 0}
 .watermark{margin-top:18px;padding-top:10px;border-top:1px dashed #1f2a37;color:#6b7280;font-size:11px}
</style></head><body>
<header><div class="t">FORANG · Repeater evidence</div><div>%s</div></header>
<main>
 <div class="col"><h2>Request (as sent)</h2><pre>%s</pre></div>
 <div class="col"><h2>Response</h2><pre>%s</pre></div>
 <div class="col"><h2>Evidence · live verification</h2><div class="panel">
   <div class="kv"><span>Target</span><b>%s</b></div>
   <div class="kv"><span>Beijing time</span><div class="big">%s</div></div>
   <div class="kv"><span>Server Date header</span>%s</div>
   <div class="kv"><span>Local capture time</span>%s</div>
   <div class="kv"><span>Note</span>%s</div>
   <div class="watermark">FORANG evidence snapshot · the screenshot is the evidence · Beijing time taken from the capturing host clock (UTC+8)</div>
 </div></div>
</main></body></html>`,
		now.Format("2006-01-02 15:04:05 MST"),
		html.EscapeString(in.RawSent),
		html.EscapeString(respHead+"\n\n"+respBody),
		html.EscapeString(in.Target),
		now.Format("2006-01-02 15:04:05 -07:00"),
		html.EscapeString(serverDate),
		now.Format("2006-01-02 15:04:05.000"),
		html.EscapeString(in.Note),
	)
}

func headerValueAll(response, name string) string {
	head, _, _ := strings.Cut(response, "\r\n\r\n")
	for _, l := range strings.Split(head, "\r\n") {
		if strings.HasPrefix(strings.ToLower(l), strings.ToLower(name)+":") {
			return strings.TrimSpace(strings.SplitN(l, ":", 2)[1])
		}
	}
	return "(no such header in the response)"
}

func splitResponse(resp string) (head, body string) {
	h, b, _ := strings.Cut(resp, "\r\n\r\n")
	return h, b
}

// CaptureScreenshot captures the evidence page with headless Chromium and returns the PNG byte count.
func CaptureScreenshot(htmlPath, pngPath string, width, height int) (int, error) {
	return CaptureScreenshotCtx(context.Background(), htmlPath, pngPath, width, height)
}

// CaptureScreenshotCtx is CaptureScreenshot, cancellable via ctx.
func CaptureScreenshotCtx(ctx context.Context, htmlPath, pngPath string, width, height int) (int, error) {
	if width <= 0 {
		width = 1600
	}
	if height <= 0 {
		height = 1000
	}
	os.MkdirAll(filepath.Dir(pngPath), 0o755)
	args := []string{
		"--headless", "--disable-gpu", "--no-sandbox", "--hide-scrollbars",
		fmt.Sprintf("--window-size=%d,%d", width, height),
		"--virtual-time-budget=4000",
		fmt.Sprintf("--screenshot=%s", pngPath),
		"file://" + htmlPath,
	}
	cmd := exec.CommandContext(ctx, "chromium", args...)
	var out strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		return 0, fmt.Errorf("chromium screenshot failed: %v; %s", err, strings.TrimSpace(out.String()))
	}
	st, err := os.Stat(pngPath)
	if err != nil {
		return 0, err
	}
	return int(st.Size()), nil
}
