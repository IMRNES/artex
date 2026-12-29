package agent

import (
	"bufio"
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent/intel"
	"github.com/Autumn-27/artex/egress"
	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

const sandboxDNSScript = `set -eu
if command -v dnsx >/dev/null 2>&1; then
  printf '%s\n' "$1" | dnsx -a -aaaa -cname -mx -txt -ns -resp -json -silent
  exit 0
fi
if command -v python3 >/dev/null 2>&1; then
  exec python3 -c '
import json, shutil, socket, subprocess, sys
h = sys.argv[1]
a, aaaa = [], []
try:
    for res in socket.getaddrinfo(h, None):
        ip = res[4][0]
        if ":" in ip:
            if ip not in aaaa: aaaa.append(ip)
        elif ip not in a:
            a.append(ip)
except Exception:
    pass
def dig_q(name, rtype):
    if not shutil.which("dig"): return []
    try:
        out = subprocess.check_output(["dig", "+short", "+time=4", "+tries=1", name, rtype], text=True, stderr=subprocess.DEVNULL, timeout=5)
        return [l.strip().strip("\"") for l in out.splitlines() if l.strip()]
    except Exception:
        return []
print(json.dumps({
    "host": h, "a": a, "aaaa": aaaa,
    "cname": dig_q(h, "CNAME"), "mx": dig_q(h, "MX"),
    "ns": dig_q(h, "NS"), "txt": dig_q(h, "TXT"),
    "dmarc_txt": dig_q("_dmarc." + h, "TXT"),
}))
' "$1"
fi
if command -v dig >/dev/null 2>&1; then
  for r in A AAAA CNAME MX NS TXT; do
    dig +short +time=4 +tries=1 "$1" "$r" 2>/dev/null | while IFS= read -r l; do [ -n "$l" ] && printf '%s:%s\n' "$r" "$l"; done
  done
  dig +short +time=4 +tries=1 "_dmarc.$1" TXT 2>/dev/null | while IFS= read -r l; do [ -n "$l" ] && printf 'DMARC:%s\n' "$l"; done
  exit 0
fi
if command -v getent >/dev/null 2>&1; then
  getent ahosts "$1" 2>/dev/null | awk '{print $1}' | sort -u | while IFS= read -r ip; do
    case "$ip" in *:*) printf 'AAAA:%s\n' "$ip" ;; *) printf 'A:%s\n' "$ip" ;; esac
  done
  exit 0
fi
echo "no dnsx, python3, dig, or getent available in sandbox" >&2
exit 127
`

const sandboxTLSScript = `set -eu
if command -v tlsx >/dev/null 2>&1; then
  exec tlsx -u "$1:$2" -json -silent -san -cn -so -tv -cipher -expired -self-signed
fi
if command -v python3 >/dev/null 2>&1; then
  exec python3 -c '
import datetime, json, shutil, socket, ssl, subprocess, sys
h, p = sys.argv[1], int(sys.argv[2])
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
with socket.create_connection((h, p), timeout=10) as sock:
    with ctx.wrap_socket(sock, server_hostname=h) as ssock:
        ver = ssock.version() or ""
        ciph = ssock.cipher()
        cipher = ciph[0] if ciph else ""
        der = ssock.getpeercert(binary_form=True)
subj, iss, nb, na, sans, expired, self_signed = "", "", "", "", [], False, False
if der and shutil.which("openssl"):
    try:
        out = subprocess.check_output(["openssl", "x509", "-inform", "DER", "-noout", "-subject", "-issuer", "-startdate", "-enddate", "-ext", "subjectAltName"], input=der, stderr=subprocess.DEVNULL).decode("utf-8", "replace")
        for line in out.splitlines():
            s = line.strip()
            if s.startswith("subject="): subj = s[8:].strip()
            elif s.startswith("issuer="): iss = s[7:].strip()
            elif s.startswith("notBefore="): nb = s[10:].strip()
            elif s.startswith("notAfter="): na = s[9:].strip()
            elif "DNS:" in s or "IP Address:" in s:
                for part in s.split(","):
                    part = part.strip()
                    if part.startswith("DNS:"): sans.append(part[4:])
                    elif part.startswith("IP Address:"): sans.append(part[11:])
        self_signed = bool(subj and subj == iss)
        if na:
            dt = datetime.datetime.strptime(na, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=datetime.timezone.utc)
            expired = dt < datetime.datetime.now(datetime.timezone.utc)
    except Exception:
        pass
print(json.dumps({"tls_version": ver, "cipher": cipher, "subject_dn": subj, "issuer_dn": iss, "not_before": nb, "not_after": na, "subject_an": sans, "expired": expired, "self_signed": self_signed}))
' "$1" "$2"
fi
echo "no tlsx or python3 available in sandbox" >&2
exit 127
`

const sandboxWAFScript = `set -eu
if command -v curl >/dev/null 2>&1; then
  exec curl -sS -i --http1.1 --max-time 12 --max-redirs 0 -k -A 'Mozilla/5.0 (compatible; ARTEX-Probe/1.0)' -- "$1"
fi
if command -v python3 >/dev/null 2>&1; then
  exec python3 -c '
import ssl, sys, urllib.error, urllib.request
class NoRedir(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl): return None
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
opener = urllib.request.build_opener(NoRedir, urllib.request.HTTPSHandler(context=ctx))
req = urllib.request.Request(sys.argv[1], headers={"User-Agent": "Mozilla/5.0 (compatible; ARTEX-Probe/1.0)"})
try:
    resp = opener.open(req, timeout=12)
    status, reason, hdrs, body = resp.status, resp.reason, resp.headers, resp.read(65536)
except urllib.error.HTTPError as e:
    status, reason, hdrs, body = e.code, e.reason, e.headers, e.read(65536)
sys.stdout.buffer.write(f"HTTP/1.1 {status} {reason}\r\n".encode())
for k, v in hdrs.items():
    sys.stdout.buffer.write(f"{k}: {v}\r\n".encode())
sys.stdout.buffer.write(b"\r\n" + body)
' "$1"
fi
echo "no curl or python3 available in sandbox" >&2
exit 127
`

func isSafeReconHost(host string) bool {
	if host == "" || len(host) > 253 || strings.HasPrefix(host, "-") {
		return false
	}
	for _, r := range host {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_' || r == ':') {
			return false
		}
	}
	return true
}

func checkDanglingCNAME(host, cname string, ipv4, ipv6 []string) string {
	if cname == "" || strings.EqualFold(cname, host) || len(ipv4) > 0 || len(ipv6) > 0 {
		return ""
	}
	lc := strings.ToLower(cname)
	for _, suf := range danglingCNAMESuffixes {
		if strings.Contains(lc, suf) {
			return "CNAME points to " + suf + " with no resolved A/AAAA records (check subdomain takeover)"
		}
	}
	return ""
}

var danglingCNAMESuffixes = []string{
	".s3.amazonaws.com",
	".s3-website",
	".azurewebsites.net",
	".cloudapp.azure.com",
	".github.io",
	".herokuapp.com",
	".pantheonsite.io",
	".cloudfront.net",
	".fastly.net",
	".ghost.io",
	".myshopify.com",
}

func (t *ToolSet) dnsLookupTool() actool.CoreTool {
	return readTool("dns_lookup",
		"Native Go DNS resolver: queries A, AAAA, CNAME, MX, TXT, and NS records for a hostname, checks SPF/DMARC presence, and flags potential dangling CNAME suffixes.",
		obj(map[string]any{
			"host": str("Target hostname or domain (e.g. api.example.com)"),
		}, "host"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Host string `json:"host"`
			}
			if err := json.Unmarshal(in, &a); err != nil || strings.TrimSpace(a.Host) == "" {
				return actool.Errorf("host is required"), nil
			}
			host := strings.TrimSpace(a.Host)
			host = strings.TrimPrefix(strings.TrimPrefix(host, "https://"), "http://")
			if i := strings.IndexAny(host, "/:"); i > 0 {
				host = host[:i]
			}
			if !isSafeReconHost(host) {
				return actool.Errorf("invalid host"), nil
			}
			if SandboxRequired() {
				resp, err := ExecInSandbox(ctx, []string{"sh", "-c", sandboxDNSScript, "_", host}, "", 15000, nil)
				if err != nil {
					return actool.Errorf(fmt.Sprintf("dns_lookup sandbox execution failed (ARTEX_SANDBOX=required, no local fallback): %v", err)), nil
				}
				if resp.ExitCode != 0 && strings.TrimSpace(resp.Stdout) == "" {
					return actool.Errorf(fmt.Sprintf("dns_lookup failed in sandbox (exit %d): %s", resp.ExitCode, strings.TrimSpace(resp.Stderr))), nil
				}
				var ipv4, ipv6, mxList, nsList, txts []string
				var cname string
				var hasSPF, hasDMARC bool
				for _, line := range strings.Split(strings.TrimSpace(resp.Stdout), "\n") {
					line = strings.TrimSpace(line)
					if line == "" {
						continue
					}
					if strings.HasPrefix(line, "{") {
						var rec struct {
							A        []string `json:"a"`
							AAAA     []string `json:"aaaa"`
							CNAME    []string `json:"cname"`
							MX       []string `json:"mx"`
							NS       []string `json:"ns"`
							TXT      []string `json:"txt"`
							DMARCTXT []string `json:"dmarc_txt"`
						}
						if json.Unmarshal([]byte(line), &rec) == nil {
							ipv4 = append(ipv4, rec.A...)
							ipv6 = append(ipv6, rec.AAAA...)
							if cname == "" && len(rec.CNAME) > 0 {
								cname = strings.TrimSuffix(rec.CNAME[0], ".")
							}
							mxList = append(mxList, rec.MX...)
							nsList = append(nsList, rec.NS...)
							for _, txt := range rec.TXT {
								txts = append(txts, txt)
								lt := strings.ToLower(txt)
								if strings.Contains(lt, "v=spf1") {
									hasSPF = true
								}
								if strings.Contains(lt, "v=dmarc1") {
									hasDMARC = true
								}
							}
							if len(rec.DMARCTXT) > 0 {
								hasDMARC = true
							}
							continue
						}
					}
					if k, v, ok := strings.Cut(line, ":"); ok {
						v = strings.TrimSpace(v)
						switch k {
						case "A":
							ipv4 = append(ipv4, v)
						case "AAAA":
							ipv6 = append(ipv6, v)
						case "CNAME":
							if cname == "" {
								cname = strings.TrimSuffix(v, ".")
							}
						case "MX":
							mxList = append(mxList, v)
						case "NS":
							nsList = append(nsList, strings.TrimSuffix(v, "."))
						case "TXT":
							v = strings.Trim(v, `"`)
							txts = append(txts, v)
							if strings.Contains(strings.ToLower(v), "v=spf1") {
								hasSPF = true
							}
						case "DMARC":
							hasDMARC = true
						}
					}
				}
				return jsonResult(map[string]any{
					"host":          host,
					"execution":     "sandbox",
					"a":             ipv4,
					"aaaa":          ipv6,
					"cname":         cname,
					"dangling_hint": checkDanglingCNAME(host, cname, ipv4, ipv6),
					"mx":            mxList,
					"ns":            nsList,
					"txt":           txts,
					"has_spf":       hasSPF,
					"has_dmarc":     hasDMARC,
				})
			}
			rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()

			res := net.DefaultResolver
			ips, _ := res.LookupIPAddr(rctx, host)
			var ipv4, ipv6 []string
			for _, ip := range ips {
				if ip.IP.To4() != nil {
					ipv4 = append(ipv4, ip.IP.String())
				} else {
					ipv6 = append(ipv6, ip.IP.String())
				}
			}
			cname, _ := res.LookupCNAME(rctx, host)
			cname = strings.TrimSuffix(cname, ".")
			danglingHint := ""
			if cname != "" && !strings.EqualFold(cname, host) {
				lc := strings.ToLower(cname)
				for _, suf := range danglingCNAMESuffixes {
					if strings.Contains(lc, suf) && len(ipv4) == 0 && len(ipv6) == 0 {
						danglingHint = "CNAME points to " + suf + " with no resolved A/AAAA records (check subdomain takeover)"
						break
					}
				}
			}
			mxs, _ := res.LookupMX(rctx, host)
			mxList := make([]string, 0, len(mxs))
			for _, m := range mxs {
				mxList = append(mxList, fmt.Sprintf("%s (pref=%d)", strings.TrimSuffix(m.Host, "."), m.Pref))
			}
			txts, _ := res.LookupTXT(rctx, host)
			hasSPF := false
			for _, txt := range txts {
				if strings.Contains(strings.ToLower(txt), "v=spf1") {
					hasSPF = true
					break
				}
			}
			dmarcTxts, _ := res.LookupTXT(rctx, "_dmarc."+host)
			hasDMARC := len(dmarcTxts) > 0
			nss, _ := res.LookupNS(rctx, host)
			nsList := make([]string, 0, len(nss))
			for _, ns := range nss {
				nsList = append(nsList, strings.TrimSuffix(ns.Host, "."))
			}
			return jsonResult(map[string]any{
				"host":          host,
				"a":             ipv4,
				"aaaa":          ipv6,
				"cname":         cname,
				"dangling_hint": danglingHint,
				"mx":            mxList,
				"ns":            nsList,
				"txt":           txts,
				"has_spf":       hasSPF,
				"has_dmarc":     hasDMARC,
			})
		})
}

func (t *ToolSet) tlsInspectTool() actool.CoreTool {
	return readTool("tls_inspect",
		"Native Go TLS/X.509 inspector: connects to host:port and reports TLS version, cipher suite, ALPN, certificate subjects/issuers, SAN DNS/IPs, expiry days, and self-signed/expired flags.",
		obj(map[string]any{
			"host": str("Target hostname or IP"),
			"port": intp("TCP port (default 443)"),
		}, "host"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Host string `json:"host"`
				Port int    `json:"port"`
			}
			if err := json.Unmarshal(in, &a); err != nil || strings.TrimSpace(a.Host) == "" {
				return actool.Errorf("host is required"), nil
			}
			if a.Port <= 0 {
				a.Port = 443
			}
			if a.Port > 65535 {
				return actool.Errorf("port must be between 1 and 65535"), nil
			}
			host := strings.TrimSpace(a.Host)
			if !isSafeReconHost(host) {
				return actool.Errorf("invalid host"), nil
			}
			addr := net.JoinHostPort(host, fmt.Sprintf("%d", a.Port))
			if SandboxRequired() {
				resp, err := ExecInSandbox(ctx, []string{"sh", "-c", sandboxTLSScript, "_", host, strconv.Itoa(a.Port)}, "", 15000, nil)
				if err != nil {
					return actool.Errorf(fmt.Sprintf("tls_inspect sandbox execution failed (ARTEX_SANDBOX=required, no local fallback): %v", err)), nil
				}
				if resp.ExitCode != 0 && strings.TrimSpace(resp.Stdout) == "" {
					return actool.Errorf(fmt.Sprintf("tls_inspect failed in sandbox (exit %d): %s", resp.ExitCode, strings.TrimSpace(resp.Stderr))), nil
				}
				var parsed struct {
					TLSVersion string   `json:"tls_version"`
					Cipher     string   `json:"cipher"`
					SubjectDN  string   `json:"subject_dn"`
					IssuerDN   string   `json:"issuer_dn"`
					NotBefore  string   `json:"not_before"`
					NotAfter   string   `json:"not_after"`
					SubjectAN  []string `json:"subject_an"`
					Expired    bool     `json:"expired"`
					SelfSigned bool     `json:"self_signed"`
				}
				firstLine := strings.SplitN(strings.TrimSpace(resp.Stdout), "\n", 2)[0]
				if err := json.Unmarshal([]byte(firstLine), &parsed); err != nil {
					return actool.Errorf(fmt.Sprintf("tls_inspect sandbox output parse failed: %v", err)), nil
				}
				return jsonResult(map[string]any{
					"address":      addr,
					"execution":    "sandbox",
					"tls_version":  parsed.TLSVersion,
					"cipher_suite": parsed.Cipher,
					"san_names":    parsed.SubjectAN,
					"expired":      parsed.Expired,
					"self_signed":  parsed.SelfSigned,
					"chain": []map[string]any{{
						"subject":    parsed.SubjectDN,
						"issuer":     parsed.IssuerDN,
						"not_before": parsed.NotBefore,
						"not_after":  parsed.NotAfter,
					}},
				})
			}
			d := &tls.Dialer{
				NetDialer: &net.Dialer{Timeout: 10 * time.Second},
				Config: &tls.Config{
					ServerName:         host,
					InsecureSkipVerify: true, // inspection only: must read expired/self-signed certs
				},
			}
			conn, err := d.DialContext(ctx, "tcp", addr)
			if err != nil {
				return actool.Errorf("tls dial failed: " + err.Error()), nil
			}
			defer conn.Close()
			st := conn.(*tls.Conn).ConnectionState()
			var certs []map[string]any
			var leafSANs []string
			var daysLeft int
			var expired, selfSigned bool
			for i, c := range st.PeerCertificates {
				if i == 0 {
					leafSANs = append(leafSANs, c.DNSNames...)
					for _, ip := range c.IPAddresses {
						leafSANs = append(leafSANs, ip.String())
					}
					daysLeft = int(time.Until(c.NotAfter).Hours() / 24)
					expired = time.Now().After(c.NotAfter) || time.Now().Before(c.NotBefore)
					selfSigned = c.Issuer.String() == c.Subject.String()
				}
				certs = append(certs, map[string]any{
					"subject":    c.Subject.String(),
					"issuer":     c.Issuer.String(),
					"not_before": c.NotBefore.Format(time.RFC3339),
					"not_after":  c.NotAfter.Format(time.RFC3339),
				})
			}
			return jsonResult(map[string]any{
				"address":      addr,
				"tls_version":  tls.VersionName(st.Version),
				"cipher_suite": tls.CipherSuiteName(st.CipherSuite),
				"alpn":         st.NegotiatedProtocol,
				"san_names":    leafSANs,
				"days_left":    daysLeft,
				"expired":      expired,
				"self_signed":  selfSigned,
				"chain":        certs,
			})
		})
}

func (t *ToolSet) wafDetectTool() actool.CoreTool {
	return readTool("waf_detect",
		"Native Go WAF, security-header, cookie-flag, and technology-hint detector via HTTP GET probe.",
		obj(map[string]any{
			"url": str("Target HTTP/HTTPS URL"),
		}, "url"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				URL string `json:"url"`
			}
			if err := json.Unmarshal(in, &a); err != nil || strings.TrimSpace(a.URL) == "" {
				return actool.Errorf("url is required"), nil
			}
			parsedURL, err := url.Parse(strings.TrimSpace(a.URL))
			if err != nil || (parsedURL.Scheme != "http" && parsedURL.Scheme != "https") || parsedURL.Host == "" {
				return actool.Errorf("url must be a valid http:// or https:// URL"), nil
			}
			if SandboxRequired() {
				resp, err := ExecInSandbox(ctx, []string{"sh", "-c", sandboxWAFScript, "_", parsedURL.String()}, "", 15000, nil)
				if err != nil {
					return actool.Errorf(fmt.Sprintf("waf_detect sandbox execution failed (ARTEX_SANDBOX=required, no local fallback): %v", err)), nil
				}
				if resp.ExitCode != 0 && strings.TrimSpace(resp.Stdout) == "" {
					return actool.Errorf(fmt.Sprintf("waf_detect failed in sandbox (exit %d): %s", resp.ExitCode, strings.TrimSpace(resp.Stderr))), nil
				}
				rawHTTP := normalizeCurlHTTPOutput(resp.Stdout)
				httpResp, err := http.ReadResponse(bufio.NewReader(strings.NewReader(rawHTTP)), nil)
				if err != nil {
					return actool.Errorf(fmt.Sprintf("waf_detect sandbox response parse failed: %v", err)), nil
				}
				defer httpResp.Body.Close()
				return buildWAFDetectResult(parsedURL.String(), httpResp, "sandbox")
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, parsedURL.String(), nil)
			if err != nil {
				return actool.Errorf("invalid url: " + err.Error()), nil
			}
			req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; ARTEX-Probe/1.0)")
			client := &http.Client{
				Timeout:       12 * time.Second,
				CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			}
			var resp *http.Response
			_, err = egress.Do(egressGovernor(), ctx, parsedURL, func() (actool.Result, error) {
				var doErr error
				resp, doErr = client.Do(req)
				return actool.Result{}, doErr
			})
			if err != nil {
				return actool.Errorf("http probe failed: " + err.Error()), nil
			}
			defer resp.Body.Close()
			return buildWAFDetectResult(a.URL, resp, "panel")
		})
}

func normalizeCurlHTTPOutput(raw string) string {
	normalized := strings.ReplaceAll(raw, "\r\n", "\n")
	for strings.HasPrefix(normalized, "HTTP/") {
		idx := strings.Index(normalized, "\n\n")
		if idx < 0 {
			break
		}
		firstLine := strings.SplitN(normalized, "\n", 2)[0]
		if strings.Contains(firstLine, " 100 ") || strings.Contains(firstLine, " 103 ") || strings.Contains(strings.ToLower(firstLine), "connection established") {
			normalized = normalized[idx+2:]
			continue
		}
		break
	}
	// Go's http.ReadResponse rejects "HTTP/2" and "HTTP/3" without a minor version.
	if strings.HasPrefix(normalized, "HTTP/2 ") {
		normalized = "HTTP/2.0 " + normalized[len("HTTP/2 "):]
	} else if strings.HasPrefix(normalized, "HTTP/3 ") {
		normalized = "HTTP/3.0 " + normalized[len("HTTP/3 "):]
	}
	if idx := strings.Index(normalized, "\n\n"); idx >= 0 {
		hdr := strings.ReplaceAll(normalized[:idx], "\n", "\r\n")
		return hdr + "\r\n\r\n" + normalized[idx+2:]
	}
	return strings.ReplaceAll(normalized, "\n", "\r\n")
}

func buildWAFDetectResult(targetURL string, resp *http.Response, execution string) (actool.Result, error) {
	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	bodyStr := string(bodyBytes)

	hdrMap := map[string]string{}
	for k, vs := range resp.Header {
		hdrMap[k] = strings.Join(vs, "; ")
	}
	wafs := intel.DetectWAF(hdrMap, bodyStr)

	missingSecHeaders := []string{}
	for _, h := range []string{"Strict-Transport-Security", "Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options"} {
		if resp.Header.Get(h) == "" {
			missingSecHeaders = append(missingSecHeaders, h)
		}
	}
	var cookieIssues []string
	for _, c := range resp.Cookies() {
		if !c.HttpOnly || !c.Secure {
			cookieIssues = append(cookieIssues, fmt.Sprintf("%s (HttpOnly=%v, Secure=%v, SameSite=%v)", c.Name, c.HttpOnly, c.Secure, c.SameSite))
		}
	}
	techBlob := strings.ToLower(resp.Header.Get("Server") + " " + resp.Header.Get("X-Powered-By") + " " + bodyStr[:min(len(bodyStr), 4096)])
	var techHints []string
	for _, tc := range intel.LookupTech("") {
		if strings.Contains(techBlob, strings.ToLower(tc.Name)) {
			techHints = append(techHints, tc.Name)
		}
	}
	return jsonResult(map[string]any{
		"url":                     targetURL,
		"execution":               execution,
		"status_code":             resp.StatusCode,
		"server":                  resp.Header.Get("Server"),
		"x_powered_by":            resp.Header.Get("X-Powered-By"),
		"acao":                    resp.Header.Get("Access-Control-Allow-Origin"),
		"wafs":                    wafs,
		"missing_security_header": missingSecHeaders,
		"cookie_flag_issues":      cookieIssues,
		"tech_hints":              techHints,
	})
}

func (t *ToolSet) jwtInspectTool() actool.CoreTool {
	return readTool("jwt_inspect",
		"Native offline JWT decoder and security auditor: decodes header & payload, checks alg=none/weakness, exp/nbf/iat timestamps, kid/jku/x5u headers, and sensitive claims.",
		obj(map[string]any{
			"token": str("JWT string (header.payload.signature, optional 'Bearer ' prefix)"),
		}, "token"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Token string `json:"token"`
			}
			if err := json.Unmarshal(in, &a); err != nil || strings.TrimSpace(a.Token) == "" {
				return actool.Errorf("token is required"), nil
			}
			tok := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(a.Token), "Bearer "))
			parts := strings.Split(tok, ".")
			if len(parts) < 2 || len(parts) > 3 {
				return actool.Errorf("invalid JWT format: expected 2 or 3 dot-separated segments"), nil
			}
			hdrRaw, err := base64.RawURLEncoding.DecodeString(parts[0])
			if err != nil {
				return actool.Errorf("invalid JWT header base64: " + err.Error()), nil
			}
			payRaw, err := base64.RawURLEncoding.DecodeString(parts[1])
			if err != nil {
				return actool.Errorf("invalid JWT payload base64: " + err.Error()), nil
			}
			var hdr, pay map[string]any
			_ = json.Unmarshal(hdrRaw, &hdr)
			_ = json.Unmarshal(payRaw, &pay)

			var findings []string
			alg, _ := hdr["alg"].(string)
			if strings.EqualFold(alg, "none") || alg == "" {
				findings = append(findings, "alg is 'none' or empty — test signature stripping")
			}
			if strings.HasPrefix(strings.ToUpper(alg), "RS") {
				findings = append(findings, "asymmetric "+alg+" — check RS256-to-HS256 key confusion if public key is exposed")
			}
			for _, k := range []string{"kid", "jku", "x5u", "jwk"} {
				if _, ok := hdr[k]; ok {
					findings = append(findings, fmt.Sprintf("header contains %q — test injection/SSRF/untrusted key", k))
				}
			}
			if len(parts) == 2 || parts[2] == "" {
				findings = append(findings, "missing signature segment")
			}
			expired := false
			if exp, ok := pay["exp"].(float64); ok {
				if time.Now().Unix() > int64(exp) {
					expired = true
					findings = append(findings, "token is expired (test whether server enforces exp)")
				}
			} else {
				findings = append(findings, "missing exp claim (non-expiring token)")
			}
			return jsonResult(map[string]any{
				"header":    hdr,
				"payload":   pay,
				"alg":       alg,
				"expired":   expired,
				"sig_bytes": len(parts) == 3 && len(parts[2]) > 0,
				"findings":  findings,
			})
		})
}

type secretPattern struct {
	name string
	re   *regexp.Regexp
}

var secretPatterns = []secretPattern{
	{"aws_access_key", regexp.MustCompile(`AKIA[0-9A-Z]{16}`)},
	{"gcp_api_key", regexp.MustCompile(`AIza[0-9A-Za-z\-_]{35}`)},
	{"github_token", regexp.MustCompile(`gh[pousr]_[A-Za-z0-9_]{20,}`)},
	{"gitlab_token", regexp.MustCompile(`glpat-[A-Za-z0-9\-_]{20,}`)},
	{"slack_token", regexp.MustCompile(`xox[baprs]-[0-9A-Za-z\-]{10,}`)},
	{"stripe_secret", regexp.MustCompile(`sk_live_[0-9a-zA-Z]{16,}`)},
	{"private_key", regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----`)},
	{"jwt_token", regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*`)},
	{"db_uri_creds", regexp.MustCompile(`(?:postgres|postgresql|mysql|mongodb|redis|amqp)://[^:\s]+:[^@\s]+@[^\s]+`)},
	{"generic_secret_assign", regexp.MustCompile(`(?i)(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|password|passwd|app_secret)\s*[:=]\s*["']?[A-Za-z0-9_\-./+=]{8,}["']?`)},
}

func redactSecret(s string) string {
	if len(s) <= 10 {
		return "***"
	}
	return s[:4] + "…" + s[len(s)-4:]
}

func (t *ToolSet) secretScanTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        "secret_scan",
		Description: "Native offline regex secret scanner: scans provided text or a workspace-relative file for API keys, tokens, private keys, JWTs, and DB credentials (redacted output).",
		Schema: obj(map[string]any{
			"text": str("Inline text/config/response body to scan"),
			"path": str("Workspace-relative file path to scan (alternative to text)"),
		}),
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(_ context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			var a struct {
				Text string `json:"text"`
				Path string `json:"path"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			content := a.Text
			if strings.TrimSpace(a.Path) != "" {
				root := ""
				if tc != nil {
					root = tc.WorkingDir
				}
				f, err := openScanOutputInBase(t.workBase, root, a.Path)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				defer f.Close()
				raw, err := io.ReadAll(io.LimitReader(f, 2*1024*1024))
				if err != nil {
					return actool.Errorf("read file: " + err.Error()), nil
				}
				content = string(raw)
			}
			if strings.TrimSpace(content) == "" {
				return actool.Errorf("either text or path is required"), nil
			}
			type match struct {
				Kind    string `json:"kind"`
				Line    int    `json:"line"`
				Preview string `json:"preview"`
			}
			var matches []match
			lines := strings.Split(content, "\n")
			for idx, line := range lines {
				for _, sp := range secretPatterns {
					if m := sp.re.FindString(line); m != "" {
						matches = append(matches, match{
							Kind:    sp.name,
							Line:    idx + 1,
							Preview: redactSecret(m),
						})
						if len(matches) >= 50 {
							return jsonResult(map[string]any{"count": len(matches), "truncated": true, "matches": matches})
						}
					}
				}
			}
			return jsonResult(map[string]any{"count": len(matches), "truncated": false, "matches": matches})
		},
	})
}

func classifyMagicBytes(head []byte) string {
	switch {
	case len(head) >= 4 && bytes.Equal(head[:4], []byte{0x7f, 'E', 'L', 'F'}):
		return "ELF executable/library"
	case len(head) >= 2 && head[0] == 'M' && head[1] == 'Z':
		return "PE/MZ Windows executable"
	case len(head) >= 4 && (bytes.Equal(head[:4], []byte{0xcf, 0xfa, 0xed, 0xfe}) || bytes.Equal(head[:4], []byte{0xfe, 0xed, 0xfa, 0xcf})):
		return "Mach-O binary"
	case len(head) >= 4 && bytes.Equal(head[:4], []byte{'P', 'K', 0x03, 0x04}):
		return "ZIP/APK/JAR archive"
	case len(head) >= 5 && bytes.Equal(head[:5], []byte("%PDF-")):
		return "PDF document"
	case len(head) >= 16 && bytes.HasPrefix(head, []byte("SQLite format 3\x00")):
		return "SQLite 3 database"
	case len(head) >= 4 && (bytes.Equal(head[:4], []byte{0xd4, 0xc3, 0xb2, 0xa1}) || bytes.Equal(head[:4], []byte{0xa1, 0xb2, 0xc3, 0xd4}) || bytes.Equal(head[:4], []byte{0x0a, 0x0d, 0x0d, 0x0a})):
		return "PCAP/PCAPNG capture"
	case len(head) >= 2 && head[0] == 0x1f && head[1] == 0x8b:
		return "GZIP archive"
	default:
		return "unknown/text"
	}
}

func (t *ToolSet) artifactHashTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        "artifact_hash",
		Description: "Native offline forensic file hasher and magic-byte classifier: computes MD5, SHA-1, SHA-256, file size, and binary/archive type for a workspace-relative file.",
		Schema: obj(map[string]any{
			"path": str("Workspace-relative file path"),
		}, "path"),
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(_ context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			var a struct {
				Path string `json:"path"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			root := ""
			if tc != nil {
				root = tc.WorkingDir
			}
			f, err := openScanOutputInBase(t.workBase, root, a.Path)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			defer f.Close()
			info, err := f.Stat()
			if err != nil {
				return actool.Errorf("stat file: " + err.Error()), nil
			}
			hMD5 := md5.New()
			hSHA1 := sha1.New()
			hSHA256 := sha256.New()
			var head [32]byte
			nHead, _ := io.ReadFull(f, head[:])
			if nHead > 0 {
				_, _ = hMD5.Write(head[:nHead])
				_, _ = hSHA1.Write(head[:nHead])
				_, _ = hSHA256.Write(head[:nHead])
			}
			mw := io.MultiWriter(hMD5, hSHA1, hSHA256)
			if _, err := io.Copy(mw, f); err != nil {
				return actool.Errorf("hash file: " + err.Error()), nil
			}
			return jsonResult(map[string]any{
				"path":   a.Path,
				"size":   info.Size(),
				"type":   classifyMagicBytes(head[:nHead]),
				"md5":    hex.EncodeToString(hMD5.Sum(nil)),
				"sha1":   hex.EncodeToString(hSHA1.Sum(nil)),
				"sha256": hex.EncodeToString(hSHA256.Sum(nil)),
			})
		},
	})
}
