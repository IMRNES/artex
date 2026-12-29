package agent

// scan_sandbox.go — sandboxed execution for port_scan and dir_scan in
// ARTEX_SANDBOX=required mode (Daytona/Docker/Kubernetes).
//
// In required mode the panel host has no route to the target; the task sandbox
// does (either directly in Daytona or through its task egress proxy in
// Docker/Kubernetes). The scan configuration is written to a temp JSON file in
// info.TaskDir (mirrored to /workspace inside the sandbox by the runner) and a
// self-contained Python 3 stdlib script runs the probes inside the sandbox.

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

// sandboxTop100Ports matches server/portscan.go:top100Ports.
var sandboxTop100Ports = []int{
	21, 22, 23, 25, 53, 80, 81, 110, 111, 135, 139, 143, 443, 445, 465, 500, 514, 543,
	548, 554, 587, 631, 646, 873, 990, 993, 995, 1080, 1099, 1194, 1433, 1434, 1521,
	1723, 1883, 2049, 2082, 2083, 2181, 2375, 2376, 2379, 2601, 2604, 3000, 3128, 3260,
	3306, 3389, 3690, 4369, 4443, 4848, 5000, 5432, 5555, 5601, 5672, 5900, 5901, 5984,
	6379, 6443, 6660, 6666, 7000, 7001, 7002, 7077, 7100, 7180, 7474, 7547, 7777, 8000,
	8001, 8008, 8009, 8010, 8020, 8042, 8060, 8069, 8080, 8081, 8086, 8088, 8090, 8091,
	8161, 8180, 8200, 8222, 8243, 8280, 8333, 8334, 8443, 8500, 8649, 8686, 8800, 8848,
	8868, 8888, 8889, 8920, 9000, 9001, 9002, 9008, 9042, 9043, 9060, 9080, 9090, 9091,
	9092, 9100, 9200, 9256, 9300, 9418, 9443, 9495, 9527, 9600, 9711, 9800, 9869, 9981,
	9990, 9999, 10000, 10001, 10010, 10250, 11211, 11883, 12201, 12443, 13000, 13306,
	15000, 15672, 16080, 18080, 18083, 19000, 19071, 20000, 20720, 21025, 28017, 30865,
	32400, 33060, 50000, 50070, 50090, 61616, 63791,
}

// sandboxDirWordlist matches server/dirscan.go:dirWordlist.
var sandboxDirWordlist = []string{
	".env", ".git/config", ".git/HEAD", ".svn/entries", ".DS_Store", ".htaccess",
	"admin", "admin/", "admin/login", "admin.php", "admin.html", "administrator/",
	"api", "api/", "api/v1", "api/v2", "actuator", "actuator/health", "actuator/env",
	"backup", "backup/", "backup.zip", "backup.sql", "back/", "bak/", "bak.zip",
	"bin/", "cache/", "cgi-bin/", "conf/", "config", "config.php", "config.json",
	"config.yml", "console", "core/", "cron/", "data/", "db/", "debug/",
	"doc/", "docs/", "dump.sql", "error/", "files/", "ftp/", "home/",
	"include/", "includes/", "install", "install/", "js/", "lib/", "login",
	"login/", "login.php", "logout", "manager/", "media/", "member/", "misc/",
	"mysql/", "old/", "phpinfo.php", "phpmyadmin/", "private/", "public/",
	"readme.txt", "robots.txt", "root/", "script/", "scripts/", "secret/",
	"server-status", "server-info", "setup/", "shop/", "site/", "source/",
	"sql/", "src/", "static/", "statistics/", "stats/", "swf/", "temp/",
	"template/", "templates/", "test", "test/", "test.php", "tmp/", "tool/",
	"tools/", "upload/", "uploads/", "user/", "users/", "util/", "utils/",
	"web-inf/web.xml", "webadmin/", "wordpress/", "wp-admin/", "wp-login.php",
	"xml/", "zip/", "1.php", "1.jsp", "index.bak", "index.old", "index.txt",
	"WEB-INF/web.xml", "META-INF/", "swagger", "swagger/", "swagger-ui.html",
	"swagger/index.html", "v2/api-docs", "v3/api-docs", "druid/index.html",
	"druid/login.html", "nacos/", "eureka/", "gateway/", "auth/", "oauth/",
	"sso/", "grafana/", "kibana/", "jenkins/", "jenkins/login", "zabbix/",
	"solr/", "es/", "elastic/", "rabbitmq/", "mongo/", "redis/", "minio/",
	"prometheus", "metrics", "health", "info", "trace", "env", "mappings",
	"beans", "configprops", "dump", "heapdump", "threaddump", "logstat",
}

const sandboxPortScanScript = `
import concurrent.futures, ipaddress, json, os, socket, struct, sys, time, urllib.parse

cfg_path = sys.argv[1]
with open(cfg_path, "r", encoding="utf-8") as f:
    cfg = json.load(f)

hosts = cfg.get("hosts", [])
ports = cfg.get("ports", [])
timeout_sec = float(cfg.get("timeout_sec", 120))
deadline = time.monotonic() + max(5.0, timeout_sec)


def get_proxy():
    for k in ("ALL_PROXY", "all_proxy", "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"):
        v = os.environ.get(k, "").strip()
        if v:
            return v
    return ""


proxy_raw = get_proxy()
proxy_url = urllib.parse.urlparse(proxy_raw if "://" in proxy_raw else "http://" + proxy_raw) if proxy_raw else None


def socks5_connect(host, port, tmo):
    p_host = proxy_url.hostname
    p_port = proxy_url.port or 1080
    s = socket.create_connection((p_host, p_port), timeout=tmo)
    try:
        s.settimeout(tmo)
        s.sendall(b"\x05\x01\x00")
        resp = s.recv(2)
        if len(resp) < 2 or resp[0] != 5 or resp[1] != 0:
            return False
        try:
            ip = ipaddress.ip_address(host)
            if ip.version == 4:
                addr = b"\x01" + ip.packed
            else:
                addr = b"\x04" + ip.packed
        except ValueError:
            hb = host.encode("idna")
            addr = b"\x03" + bytes([len(hb)]) + hb
        s.sendall(b"\x05\x01\x00" + addr + struct.pack("!H", port))
        rep = s.recv(4)
        if len(rep) < 4 or rep[1] != 0:
            return False
        return True
    finally:
        s.close()


def http_connect(host, port, tmo):
    p_host = proxy_url.hostname
    p_port = proxy_url.port or 80
    s = socket.create_connection((p_host, p_port), timeout=tmo)
    try:
        s.settimeout(tmo)
        req = f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n"
        s.sendall(req.encode("ascii"))
        buf = b""
        while b"\r\n\r\n" not in buf and len(buf) < 4096:
            c = s.recv(1024)
            if not c:
                break
            buf += c
        line = buf.split(b"\r\n", 1)[0]
        return b" 200" in line
    finally:
        s.close()


def probe(task):
    host, port = task
    rem = deadline - time.monotonic()
    if rem <= 0:
        return host, port, False
    tmo = min(2.5, max(0.2, rem))
    try:
        if proxy_url and proxy_url.hostname:
            scheme = (proxy_url.scheme or "").lower()
            if scheme in ("socks5", "socks5h"):
                return host, port, socks5_connect(host, port, tmo)
            if scheme in ("http", "https"):
                return host, port, http_connect(host, port, tmo)
        s = socket.create_connection((host, port), timeout=tmo)
        s.close()
        return host, port, True
    except Exception:
        return host, port, False


tasks = [(h, int(p)) for h in hosts for p in ports]
open_map = {}
workers = min(100, max(1, len(tasks)))
with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
    for h, p, ok in ex.map(probe, tasks):
        if ok:
            open_map.setdefault(h, []).append(p)

out_hosts = []
open_total = 0
for h in hosts:
    ps = sorted(set(open_map.get(h, [])))
    if ps:
        out_hosts.append({"host": h, "ports": ps})
        open_total += len(ps)

print(json.dumps({
    "hosts": out_hosts,
    "scanned": len(hosts),
    "total": len(hosts),
    "open_total": open_total,
}))
`

const sandboxDirScanScript = `
import concurrent.futures, json, ssl, sys, time, urllib.error, urllib.request

cfg_path = sys.argv[1]
with open(cfg_path, "r", encoding="utf-8") as f:
    cfg = json.load(f)

base_url = cfg.get("base_url", "").rstrip("/")
paths = cfg.get("paths", [])
timeout_sec = float(cfg.get("timeout_sec", 120))
deadline = time.monotonic() + max(5.0, timeout_sec)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


ctx = ssl._create_unverified_context()
opener = urllib.request.build_opener(
    urllib.request.ProxyHandler(),
    urllib.request.HTTPSHandler(context=ctx),
    NoRedirect(),
)


def probe(path):
    rem = deadline - time.monotonic()
    if rem <= 0:
        return None
    tmo = min(6.0, max(0.5, rem))
    url = base_url + "/" + path.lstrip("/")
    req = urllib.request.Request(
        url,
        method="GET",
        headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) FORANG-DirScan"},
    )
    try:
        with opener.open(req, timeout=tmo) as resp:
            code = int(resp.status)
            size = int(resp.headers.get("Content-Length") or 0)
            loc = resp.headers.get("Location") or ""
            resp.read(4096)
    except urllib.error.HTTPError as e:
        code = int(e.code)
        size = int(e.headers.get("Content-Length") or 0) if e.headers else 0
        loc = (e.headers.get("Location") or "") if e.headers else ""
    except Exception:
        return False, None
    if code != 404 and code != 0:
        hit = {"path": path, "status": code, "size": size}
        if loc:
            hit["location"] = loc[:200]
        return True, hit
    return True, None


hits = []
scanned = 0
workers = min(25, max(1, len(paths)))
with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
    for res in ex.map(probe, paths):
        if res is None:
            continue
        ok, hit = res
        scanned += 1
        if hit is not None:
            hits.append(hit)

print(json.dumps({
    "hits": hits,
    "scanned": scanned,
    "total": len(paths),
}))
`

func incSandboxIP(ip net.IP) {
	for j := len(ip) - 1; j >= 0; j-- {
		ip[j]++
		if ip[j] > 0 {
			break
		}
	}
}

func expandSandboxScanTargets(spec string) ([]string, error) {
	seen := map[string]bool{}
	out := []string{}
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if strings.Contains(part, "/") {
			ip, ipnet, err := net.ParseCIDR(part)
			if err != nil {
				return nil, fmt.Errorf("invalid CIDR: %s", part)
			}
			ones, bits := ipnet.Mask.Size()
			if bits-ones > 12 {
				return nil, fmt.Errorf("CIDR %s covers too large a range (at most /20)", part)
			}
			for cur := ip.Mask(ipnet.Mask); ipnet.Contains(cur); incSandboxIP(cur) {
				if !seen[cur.String()] {
					seen[cur.String()] = true
					out = append(out, cur.String())
				}
				if len(out) > 512 {
					return nil, fmt.Errorf("expanded host count exceeds the limit of 512")
				}
			}
			continue
		}
		if i := strings.Index(part, "-"); i > 0 {
			lo := net.ParseIP(strings.TrimSpace(part[:i]))
			if lo != nil && lo.To4() != nil {
				base := lo.To4()[:3]
				hiN, err2 := strconv.Atoi(strings.TrimSpace(part[i+1:]))
				loN := int(lo.To4()[3])
				if err2 == nil && hiN >= loN && hiN <= 255 && hiN-loN <= 255 {
					for n := loN; n <= hiN; n++ {
						ip := net.IPv4(base[0], base[1], base[2], byte(n)).String()
						if !seen[ip] {
							seen[ip] = true
							out = append(out, ip)
						}
					}
					continue
				}
			}
			return nil, fmt.Errorf("invalid range: %s", part)
		}
		if !seen[part] {
			seen[part] = true
			out = append(out, part)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no valid targets")
	}
	return out, nil
}

func resolveSandboxScanPorts(spec string) ([]int, error) {
	spec = strings.TrimSpace(strings.ToLower(spec))
	if spec == "" || spec == "top100" {
		out := make([]int, len(sandboxTop100Ports))
		copy(out, sandboxTop100Ports)
		return out, nil
	}
	seen := map[int]bool{}
	var out []int
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if i := strings.Index(part, "-"); i > 0 {
			lo, err1 := strconv.Atoi(strings.TrimSpace(part[:i]))
			hi, err2 := strconv.Atoi(strings.TrimSpace(part[i+1:]))
			if err1 != nil || err2 != nil || lo < 1 || hi > 65535 || lo > hi {
				return nil, fmt.Errorf("invalid port range: %s", part)
			}
			for p := lo; p <= hi; p++ {
				if !seen[p] {
					seen[p] = true
					out = append(out, p)
				}
			}
			continue
		}
		p, err := strconv.Atoi(part)
		if err != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("invalid port: %s", part)
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no valid ports")
	}
	sort.Ints(out)
	return out, nil
}

func buildSandboxDirPaths(wordlist, extensions string) []string {
	var words []string
	for _, l := range strings.Split(wordlist, "\n") {
		l = strings.TrimSpace(l)
		if l != "" && !strings.HasPrefix(l, "#") {
			words = append(words, strings.Trim(l, "/"))
		}
	}
	if len(words) == 0 {
		words = sandboxDirWordlist
	}
	exts := []string{""}
	if e := strings.TrimSpace(extensions); e != "" {
		for _, x := range strings.Split(e, ",") {
			x = strings.TrimSpace(x)
			if x != "" {
				if !strings.HasPrefix(x, ".") {
					x = "." + x
				}
				exts = append(exts, x)
			}
		}
	}
	seen := map[string]bool{}
	var paths []string
	for _, wd := range words {
		for _, ex := range exts {
			p := wd + ex
			if !seen[p] {
				seen[p] = true
				paths = append(paths, p)
			}
		}
	}
	return paths
}

func (t *ToolSet) runPortScanSandbox(ctx context.Context, targets, portsSpec string, timeoutSec, waitSec int) (actool.Result, error) {
	if SandboxContextMissing(ctx) {
		return actool.Errorf("port_scan needs a task sandbox in ARTEX_SANDBOX=required mode, but this conversation has no sandbox context (no local fallback). Run it as a task."), nil
	}
	info, err := CurrentSandboxRunInfo(ctx)
	if err != nil {
		return actool.Errorf("port_scan: " + err.Error()), nil
	}
	hosts, err := expandSandboxScanTargets(targets)
	if err != nil {
		return actool.Errorf("invalid targets: " + err.Error()), nil
	}
	ports, err := resolveSandboxScanPorts(portsSpec)
	if err != nil {
		return actool.Errorf("invalid ports: " + err.Error()), nil
	}
	durSec := waitSec
	if durSec <= 0 {
		durSec = timeoutSec
	}
	if durSec <= 0 {
		durSec = 120
	}
	execTimeoutMS := durSec*1000 + 15000
	if execTimeoutMS > sandbox.MaxTimeoutMS-15000 {
		execTimeoutMS = sandbox.MaxTimeoutMS - 15000
		durSec = (execTimeoutMS - 15000) / 1000
	}
	cfgName := ".artex-portscan-" + newBashExecID() + ".json"
	cfgPath, err := sandboxHTTPPath(info.TaskDir, cfgName)
	if err != nil {
		return actool.Errorf("port_scan: " + err.Error()), nil
	}
	cfgBytes, err := json.Marshal(map[string]any{
		"hosts":       hosts,
		"ports":       ports,
		"timeout_sec": durSec,
	})
	if err != nil {
		return actool.Errorf("port_scan: " + err.Error()), nil
	}
	if err := os.MkdirAll(info.TaskDir, 0o700); err != nil {
		return actool.Errorf("port_scan: cannot prepare workspace: " + err.Error()), nil
	}
	if err := os.WriteFile(cfgPath, cfgBytes, 0o600); err != nil {
		return actool.Errorf("port_scan: cannot write scan config: " + err.Error()), nil
	}
	defer os.Remove(cfgPath)

	resp, err := ExecInSandbox(ctx, []string{"python3", "-c", sandboxPortScanScript, cfgName}, "", execTimeoutMS, nil)
	if err != nil {
		t.recordAction("port_scan", "port scan failed in sandbox", map[string]any{
			"target": targets, "result": "fail", "error": truncateStr(err.Error(), 200),
		})
		return actool.Errorf("port_scan failed in sandbox: " + err.Error()), nil
	}
	if resp.TimedOut {
		t.recordAction("port_scan", "port scan timed out in sandbox", map[string]any{
			"target": targets, "result": "fail",
		})
		return actool.Errorf("port_scan timed out inside the task sandbox"), nil
	}
	out := strings.TrimSpace(resp.Stdout)
	if resp.ExitCode != 0 || out == "" {
		msg := strings.TrimSpace(resp.Stderr)
		if msg == "" {
			msg = fmt.Sprintf("exit code %d", resp.ExitCode)
		}
		t.recordAction("port_scan", "port scan failed in sandbox", map[string]any{
			"target": targets, "result": "fail", "error": truncateStr(msg, 200),
		})
		return actool.Errorf("port_scan failed in sandbox: " + msg), nil
	}
	var parsed struct {
		Hosts []struct {
			Host  string `json:"host"`
			Ports []int  `json:"ports"`
		} `json:"hosts"`
		Scanned   int `json:"scanned"`
		Total     int `json:"total"`
		OpenTotal int `json:"open_total"`
	}
	if err := json.Unmarshal([]byte(out), &parsed); err != nil {
		return actool.Errorf("port_scan: invalid output from sandbox: " + err.Error()), nil
	}
	var openSum strings.Builder
	for i, h := range parsed.Hosts {
		if i >= 10 {
			fmt.Fprintf(&openSum, "…%d hosts have open ports in total", len(parsed.Hosts))
			break
		}
		ps := make([]string, len(h.Ports))
		for j, p := range h.Ports {
			ps[j] = strconv.Itoa(p)
		}
		fmt.Fprintf(&openSum, "%s: %s\n", h.Host, strings.Join(ps, ","))
	}
	t.recordAction("port_scan", fmt.Sprintf("port scan %s: %d/%d hosts, %d open ports", truncateStr(targets, 40), parsed.Scanned, parsed.Total, parsed.OpenTotal), map[string]any{
		"target": targets, "result": "ok", "open_total": parsed.OpenTotal, "hosts_hit": len(parsed.Hosts),
	})
	var b strings.Builder
	fmt.Fprintf(&b, "✅ port scan complete (%d/%d hosts, %d open ports)\n", parsed.Scanned, parsed.Total, parsed.OpenTotal)
	b.WriteString(strings.TrimRight(openSum.String(), "\n"))
	return actool.Text(b.String()), nil
}

func (t *ToolSet) runDirScanSandbox(ctx context.Context, baseURL, wordlist, extensions string, waitSec int) (actool.Result, error) {
	if SandboxContextMissing(ctx) {
		return actool.Errorf("dir_scan needs a task sandbox in ARTEX_SANDBOX=required mode, but this conversation has no sandbox context (no local fallback). Run it as a task."), nil
	}
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if !strings.HasPrefix(base, "http://") && !strings.HasPrefix(base, "https://") {
		return actool.Errorf("base_url must start with http:// or https://"), nil
	}
	info, err := CurrentSandboxRunInfo(ctx)
	if err != nil {
		return actool.Errorf("dir_scan: " + err.Error()), nil
	}
	paths := buildSandboxDirPaths(wordlist, extensions)
	durSec := waitSec
	if durSec <= 0 {
		durSec = 120
	}
	execTimeoutMS := durSec*1000 + 15000
	if execTimeoutMS > sandbox.MaxTimeoutMS-15000 {
		execTimeoutMS = sandbox.MaxTimeoutMS - 15000
		durSec = (execTimeoutMS - 15000) / 1000
	}
	cfgName := ".artex-dirscan-" + newBashExecID() + ".json"
	cfgPath, err := sandboxHTTPPath(info.TaskDir, cfgName)
	if err != nil {
		return actool.Errorf("dir_scan: " + err.Error()), nil
	}
	cfgBytes, err := json.Marshal(map[string]any{
		"base_url":    base,
		"paths":       paths,
		"timeout_sec": durSec,
	})
	if err != nil {
		return actool.Errorf("dir_scan: " + err.Error()), nil
	}
	if err := os.MkdirAll(info.TaskDir, 0o700); err != nil {
		return actool.Errorf("dir_scan: cannot prepare workspace: " + err.Error()), nil
	}
	if err := os.WriteFile(cfgPath, cfgBytes, 0o600); err != nil {
		return actool.Errorf("dir_scan: cannot write scan config: " + err.Error()), nil
	}
	defer os.Remove(cfgPath)

	resp, err := ExecInSandbox(ctx, []string{"python3", "-c", sandboxDirScanScript, cfgName}, "", execTimeoutMS, nil)
	if err != nil {
		t.recordAction("dir_scan", "directory scan failed in sandbox", map[string]any{
			"target": base, "result": "fail", "error": truncateStr(err.Error(), 200),
		})
		return actool.Errorf("dir_scan failed in sandbox: " + err.Error()), nil
	}
	if resp.TimedOut {
		t.recordAction("dir_scan", "directory scan timed out in sandbox", map[string]any{
			"target": base, "result": "fail",
		})
		return actool.Errorf("dir_scan timed out inside the task sandbox"), nil
	}
	out := strings.TrimSpace(resp.Stdout)
	if resp.ExitCode != 0 || out == "" {
		msg := strings.TrimSpace(resp.Stderr)
		if msg == "" {
			msg = fmt.Sprintf("exit code %d", resp.ExitCode)
		}
		t.recordAction("dir_scan", "directory scan failed in sandbox", map[string]any{
			"target": base, "result": "fail", "error": truncateStr(msg, 200),
		})
		return actool.Errorf("dir_scan failed in sandbox: " + msg), nil
	}
	var parsed struct {
		Hits []struct {
			Path   string `json:"path"`
			Status int    `json:"status"`
			Size   int64  `json:"size"`
			Where  string `json:"location"`
		} `json:"hits"`
		Scanned int `json:"scanned"`
		Total   int `json:"total"`
	}
	if err := json.Unmarshal([]byte(out), &parsed); err != nil {
		return actool.Errorf("dir_scan: invalid output from sandbox: " + err.Error()), nil
	}
	var b strings.Builder
	hits := parsed.Hits
	fmt.Fprintf(&b, "✅ directory scan complete (%d/%d paths, %d hits)\n", parsed.Scanned, parsed.Total, len(hits))
	for i, h := range hits {
		if i >= 30 {
			fmt.Fprintf(&b, "…%d hits in total\n", len(hits))
			break
		}
		line := fmt.Sprintf("  [%d] /%s", h.Status, h.Path)
		if h.Where != "" {
			line += " → " + truncateStr(h.Where, 60)
		}
		b.WriteString(line + "\n")
	}
	t.recordAction("dir_scan", fmt.Sprintf("directory scan %s: %d paths hit", truncateStr(base, 40), len(hits)), map[string]any{
		"target": base, "result": "ok", "hits": len(hits), "scanned": parsed.Scanned,
	})
	return actool.Text(strings.TrimRight(b.String(), "\n")), nil
}
