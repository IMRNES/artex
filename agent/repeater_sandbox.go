package agent

// repeater_sandbox.go — raw HTTP replay through the task sandbox in
// ARTEX_SANDBOX=required mode. The panel has no path to the target there: the
// sandbox's only egress is its proxy (Daytona inherits the egress proxy as
// HTTP_PROXY/HTTPS_PROXY), so the packet is written from inside the sandbox over
// a CONNECT tunnel and the parsed hops come back as a repeater.Result, the same
// shape the panel-side repeater.Send produces. The target gate still runs on the
// tool call before it reaches here.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/repeater"
	"github.com/Autumn-27/artex/sandbox"
)

const sandboxRepeaterScript = `
import base64, gzip, json, os, socket, ssl, sys, time, urllib.parse, zlib

raw = base64.b64decode(sys.argv[1]).decode("utf-8", "replace")
force_https = sys.argv[2] == "1"
follow_redirect = sys.argv[3] == "1"
max_body = int(sys.argv[4]) * 1024
timeout = float(sys.argv[5])
if max_body <= 0:
    max_body = 1024 * 1024
if timeout <= 0:
    timeout = 30.0


def normalize(s):
    s = s.replace("\r\n", "\n").replace("\r", "\n").lstrip("\n")
    return s.replace("\n", "\r\n")


def target(req, force):
    scheme, host, port = "http", "", 80
    head = req.split("\r\n\r\n", 1)[0]
    lines = head.split("\r\n")
    if not lines or " " not in lines[0]:
        raise ValueError("invalid request line (expected METHOD PATH HTTP/x.x)")
    parts = lines[0].split()
    if len(parts) >= 2 and parts[1].startswith("https://"):
        scheme = "https"
    for l in lines[1:]:
        if l.lower().startswith("host:"):
            h = l.split(":", 1)[1].strip()
            if ":" in h:
                hp = h.split(":", 1)
                host = hp[0].strip()
                try:
                    port = int(hp[1].strip())
                except Exception:
                    pass
            else:
                host = h.strip()
            break
    if not host:
        raise ValueError("the request has no Host header")
    if force:
        scheme = "https"
    if scheme == "https" and port == 80:
        port = 443
    return scheme, host, port


def proxy_url(scheme):
    keys = ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy") if scheme == "https" else ("HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy")
    for k in keys:
        v = os.environ.get(k)
        if v:
            return v
    return ""


def open_conn(scheme, host, port):
    p = proxy_url(scheme)
    if p:
        u = urllib.parse.urlparse(p if "://" in p else "http://" + p)
        s = socket.create_connection((u.hostname, u.port or 80), timeout=timeout)
        s.settimeout(timeout)
        s.sendall(("CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\n\r\n" % (host, port, host, port)).encode())
        buf = b""
        while b"\r\n\r\n" not in buf:
            c = s.recv(4096)
            if not c:
                break
            buf += c
        line = buf.split(b"\r\n", 1)[0]
        if b" 200" not in line:
            s.close()
            raise OSError("proxy CONNECT refused: " + line.decode("latin1", "replace"))
    else:
        s = socket.create_connection((host, port), timeout=timeout)
        s.settimeout(timeout)
    if scheme == "https":
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        s = ctx.wrap_socket(s, server_hostname=host)
    return s


def dechunk(b):
    out = b""
    while b:
        i = b.find(b"\r\n")
        if i < 0:
            out += b
            break
        size_hex = b[:i].strip().split(b";", 1)[0]
        try:
            size = int(size_hex, 16)
        except Exception:
            out += b
            break
        b = b[i + 2:]
        if size == 0:
            break
        if len(b) < size:
            out += b
            break
        out += b[:size]
        b = b[size:]
        if b.startswith(b"\r\n"):
            b = b[2:]
    return out


def decompress(headers, body):
    enc = ""
    for l in headers.split("\r\n"):
        if l.lower().startswith("content-encoding:"):
            enc = l.split(":", 1)[1].strip().lower()
    try:
        if enc == "gzip":
            return gzip.decompress(body)
        if enc == "deflate":
            try:
                return zlib.decompress(body)
            except Exception:
                return zlib.decompress(body, -zlib.MAX_WBITS)
    except Exception:
        return body
    return body


def send_once(scheme, host, port, data):
    start = time.time()
    try:
        s = open_conn(scheme, host, port)
    except Exception as e:
        return "", "", "", int((time.time() - start) * 1000), str(e)
    allb = b""
    try:
        s.sendall(data)
        while True:
            try:
                c = s.recv(32768)
            except Exception:
                break
            if not c:
                break
            allb += c
            if len(allb) >= max_body:
                allb = allb[:max_body]
                break
    except Exception as e:
        try:
            s.close()
        except Exception:
            pass
        return "", "", "", int((time.time() - start) * 1000), str(e)
    try:
        s.close()
    except Exception:
        pass
    elapsed = int((time.time() - start) * 1000)
    out = allb
    sep = out.find(b"\r\n\r\n")
    if sep < 0:
        return "", out.decode("utf-8", "replace"), "", elapsed, ""
    head = out[:sep].decode("utf-8", "replace")
    rest = out[sep + 4:]
    lines = head.split("\r\n", 1)
    status = lines[0]
    headers = lines[1] if len(lines) > 1 else ""
    if "transfer-encoding: chunked" in headers.lower():
        rest = dechunk(rest)
    rest = decompress(headers, rest)
    return status, headers, rest.decode("utf-8", "replace"), elapsed, ""


def header_value(headers, name):
    for l in headers.split("\r\n"):
        if l.lower().startswith(name.lower() + ":"):
            return l.split(":", 1)[1].strip()
    return ""


def redirect_raw(prev, prev_scheme, prev_host, prev_port, location):
    u = urllib.parse.urlparse(location)
    scheme, host, port = prev_scheme, prev_host, prev_port
    if u.scheme and u.netloc:
        scheme = u.scheme
        host = u.hostname
        port = 443 if scheme == "https" else 80
        if u.port:
            port = u.port
    path = u.path or "/"
    if u.query:
        path += "?" + u.query
    lines = prev.split("\r\n")
    req = lines[0].split()
    if not req:
        raise ValueError("the original request line is invalid")
    method = "HEAD" if req[0] == "HEAD" else "GET"
    sb = "%s %s HTTP/1.1\r\n" % (method, path)
    in_host = False
    for l in lines[1:]:
        ll = l.lower()
        if ll.startswith("host:"):
            if (port == 80 and scheme == "http") or (port == 443 and scheme == "https"):
                sb += "Host: %s\r\n" % host
            else:
                sb += "Host: %s:%d\r\n" % (host, port)
            in_host = True
            continue
        if ll.startswith("content-length:") or ll.startswith("transfer-encoding:"):
            continue
        sb += l + "\r\n"
    if not in_host:
        sb += "Host: %s\r\n" % host
    sb += "\r\n"
    return sb, scheme, host, port


res = {"scheme": "", "host": "", "port": 0, "hops": [], "final": {}, "total_ms": 0}
try:
    cur = normalize(raw)
except Exception as e:
    print(json.dumps({"error": str(e)}))
    sys.exit(0)

cur_scheme, cur_host, cur_port = "", "", 0
try:
    for hop in range(6):
        if hop == 0:
            scheme, host, port = target(cur, force_https)
        else:
            scheme, host, port = cur_scheme, cur_host, cur_port
        res["scheme"], res["host"], res["port"] = scheme, host, port
        b = cur
        if "connection:" not in cur.lower():
            i = b.find("\r\n\r\n")
            if i >= 0:
                b = b[:i] + "\r\nConnection: close" + b[i:]
        h = {"request_sent": b}
        st, hd, bd, el, err = send_once(scheme, host, port, b.encode("utf-8", "replace"))
        h.update({"status_line": st, "headers": hd, "body": bd, "elapsed_ms": el})
        if err:
            h["err"] = err
        res["hops"].append(h)
        res["final"] = h
        res["total_ms"] += el
        if not follow_redirect or err:
            break
        if not st.startswith("HTTP/1."):
            break
        if "3" not in st[:13]:
            break
        loc = header_value(hd, "Location")
        if not loc:
            break
        try:
            cur, cur_scheme, cur_host, cur_port = redirect_raw(cur, scheme, host, port, loc)
        except Exception:
            break
except Exception as e:
    res["error"] = str(e)
print(json.dumps(res))
`

// sandboxRepeaterSend replays raw inside the task's sandbox and returns the
// same Result the panel-side repeater.Send produces.
func sandboxRepeaterSend(ctx context.Context, raw string, opt repeater.Options) (*repeater.Result, error) {
	if opt.MaxBodyKB <= 0 {
		opt.MaxBodyKB = 1024
	}
	if opt.TimeoutSec <= 0 {
		opt.TimeoutSec = 30
	}
	timeoutMS := opt.TimeoutSec*1000 + 15000
	if timeoutMS > sandbox.MaxTimeoutMS-20000 {
		timeoutMS = sandbox.MaxTimeoutMS - 20000
	}
	argv := []string{
		"python3", "-c", sandboxRepeaterScript,
		base64.StdEncoding.EncodeToString([]byte(raw)),
		"0", "0", strconv.Itoa(opt.MaxBodyKB), strconv.Itoa(opt.TimeoutSec),
	}
	if opt.ForceHTTPS {
		argv[4] = "1"
	}
	if opt.FollowRedirect {
		argv[5] = "1"
	}
	resp, err := ExecInSandbox(ctx, argv, "", timeoutMS, nil)
	if err != nil {
		return nil, err
	}
	if resp.TimedOut {
		return nil, errors.New("repeater timed out inside the sandbox")
	}
	out := strings.TrimSpace(resp.Stdout)
	if out == "" {
		msg := strings.TrimSpace(resp.Stderr)
		if msg == "" {
			msg = fmt.Sprintf("exit code %d", resp.ExitCode)
		}
		return nil, fmt.Errorf("sandbox repeater failed: %s", msg)
	}
	if i := strings.LastIndexByte(out, '\n'); i >= 0 {
		out = out[i+1:]
	}
	var parsed struct {
		repeater.Result
		Error string `json:"error"`
	}
	if err := json.Unmarshal([]byte(out), &parsed); err != nil {
		return nil, fmt.Errorf("sandbox repeater returned invalid output: %w", err)
	}
	if parsed.Error != "" {
		return nil, errors.New(parsed.Error)
	}
	return &parsed.Result, nil
}

// sendRepeater chooses the sandbox path in ARTEX_SANDBOX=required mode and the
// panel-side repeater.Send otherwise.
func sendRepeater(ctx context.Context, raw string, opt repeater.Options) (*repeater.Result, error) {
	if SandboxRequired() {
		return sandboxRepeaterSend(ctx, raw, opt)
	}
	return repeater.Send(raw, opt)
}
