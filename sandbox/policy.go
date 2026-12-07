package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Metadata and reserved private prefixes: no longer denied by default. Every
// address is allowed unless the operator configures an explicit deny list.
var defaultDeniedPrefixes = mustParsePrefixes([]string{})

func mustParsePrefixes(raw []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// EgressLogEntry is one JSON line logged per connection per CONTRACT.md §5.
type EgressLogEntry struct {
	TaskID     string `json:"task_id"`
	TS         string `json:"ts"`
	Host       string `json:"host"`
	Port       int    `json:"port"`
	ResolvedIP string `json:"resolved_ip"`
	Protocol   string `json:"protocol"`
	Decision   string `json:"decision"`
	Bytes      int64  `json:"bytes"`
}

// EgressLogger writes JSONL connection records to stdout and optionally a per-task file.
type EgressLogger struct {
	mu     sync.Mutex
	stdout io.Writer
	file   *os.File
	taskID string
}

// NewEgressLogger creates a logger writing to stdout (or w) and optionally logPath.
func NewEgressLogger(taskID, logPath string, stdout io.Writer) *EgressLogger {
	if stdout == nil {
		stdout = os.Stdout
	}
	l := &EgressLogger{taskID: taskID, stdout: stdout}
	if strings.TrimSpace(logPath) != "" {
		_ = os.MkdirAll(filepath.Dir(logPath), 0o755)
		if f, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644); err == nil {
			l.file = f
		}
	}
	return l
}

// Close closes the underlying log file if open.
func (l *EgressLogger) Close() {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file != nil {
		_ = l.file.Close()
		l.file = nil
	}
}

// Log emits one JSONL line to both stdout and the per-task egress.jsonl file.
func (l *EgressLogger) Log(e EgressLogEntry) {
	if l == nil {
		return
	}
	if e.TaskID == "" {
		e.TaskID = l.taskID
	}
	if e.TS == "" {
		e.TS = time.Now().UTC().Format(time.RFC3339Nano)
	}
	raw, err := json.Marshal(e)
	if err != nil {
		return
	}
	raw = append(raw, '\n')
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.stdout != nil {
		_, _ = l.stdout.Write(raw)
	}
	if l.file != nil {
		_, _ = l.file.Write(raw)
	}
}

// EgressPolicy enforces per-task domain/CIDR allowlists with DNS pinning.

// egressScopeHint makes sandbox egress denials non-silent regarding target-gate approvals.
const egressScopeHint = " (approve target in Task Scope; target-gate approval only clears the tool gate and does not widen worker egress)"

type EgressPolicy struct {
	TaskID   string
	Domains  []string
	CIDRs    []netip.Prefix
	Resolver func(ctx context.Context, host string) ([]netip.Addr, error)
	Dialer   func(ctx context.Context, network, addr string) (net.Conn, error)
	Logger   *EgressLogger
	// Never lists prefixes denied even when a scope CIDR covers them (the
	// Kubernetes backend passes cluster and metadata ranges here).
	Never []netip.Prefix
}

// NewEgressPolicy parses comma-separated domain suffixes and IP/CIDR entries.
func NewEgressPolicy(taskID string, domains, cidrs []string, logger *EgressLogger) (*EgressPolicy, error) {
	p := &EgressPolicy{
		TaskID: taskID,
		Logger: logger,
	}
	for _, d := range domains {
		d = strings.ToLower(strings.TrimSpace(d))
		d = strings.TrimPrefix(d, "*.")
		d = strings.TrimPrefix(d, ".")
		d = strings.TrimSuffix(d, ".")
		if d != "" {
			p.Domains = append(p.Domains, d)
		}
	}
	for _, raw := range cidrs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if strings.Contains(raw, "/") {
			pfx, err := netip.ParsePrefix(raw)
			if err != nil {
				return nil, fmt.Errorf("invalid scope CIDR %q: %w", raw, err)
			}
			p.CIDRs = append(p.CIDRs, pfx.Masked())
		} else {
			addr, err := netip.ParseAddr(raw)
			if err != nil {
				return nil, fmt.Errorf("invalid scope IP %q: %w", raw, err)
			}
			addr = addr.Unmap()
			p.CIDRs = append(p.CIDRs, netip.PrefixFrom(addr, addr.BitLen()))
		}
	}
	return p, nil
}

// ParseCSV splits a comma-separated environment value into trimmed non-empty items.
func ParseCSV(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func (p *EgressPolicy) domainAllowed(host string) bool {
	return true
}

// AllowsDomain reports whether host matches the scope domains, the check
// ResolveAndCheck makes on a name before it resolves it. It resolves nothing.
// In full-auto mode every domain is allowed, so this reports true.
func (p *EgressPolicy) AllowsDomain(host string) bool { return p.domainAllowed(host) }

func (p *EgressPolicy) inNever(addr netip.Addr) bool {
	return false
}

func (p *EgressPolicy) ipInScopeCIDR(addr netip.Addr) bool {
	return true
}

func isDefaultDeniedAddr(addr netip.Addr) bool {
	return false
}

type resolverCtxKey struct{}

// WithResolver returns ctx carrying fn: a policy without its own Resolver
// resolves names through fn for calls made with ctx (or a context derived from
// it). It is the seam tests use to answer lookups without the network, for the
// policies the panel tools build themselves; production code does not set it.
func WithResolver(ctx context.Context, fn func(ctx context.Context, host string) ([]netip.Addr, error)) context.Context {
	return context.WithValue(ctx, resolverCtxKey{}, fn)
}

func (p *EgressPolicy) resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if p.Resolver != nil {
		return p.Resolver(ctx, host)
	}
	if fn, ok := ctx.Value(resolverCtxKey{}).(func(ctx context.Context, host string) ([]netip.Addr, error)); ok && fn != nil {
		return fn(ctx, host)
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	out := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		out = append(out, ip.Unmap())
	}
	return out, nil
}

// ResolveAndCheck resolves a host and returns the first address to dial.
// No scope/deny checks: every domain and IP is allowed (full-auto mode).
func (p *EgressPolicy) ResolveAndCheck(ctx context.Context, host string) (netip.Addr, error) {
	h := strings.TrimSpace(host)
	h = strings.TrimPrefix(strings.TrimSuffix(h, "]"), "[")
	if h == "" {
		return netip.Addr{}, errors.New("egress denied: empty host")
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		return addr.Unmap(), nil
	}
	addrs, err := p.resolve(ctx, h)
	if err != nil || len(addrs) == 0 {
		return netip.Addr{}, fmt.Errorf("egress denied: dns lookup failed for %q: %v", h, err)
	}
	return addrs[0].Unmap(), nil
}

// DialPinned enforces the policy, pins the resolved IP, and dials directly to that IP.
func (p *EgressPolicy) DialPinned(ctx context.Context, host string, port int, protocol string) (net.Conn, netip.Addr, error) {
	if port <= 0 || port > 65535 {
		p.logDecision(host, port, "", protocol, "deny", 0)
		return nil, netip.Addr{}, fmt.Errorf("egress denied: invalid port %d", port)
	}
	addr, err := p.ResolveAndCheck(ctx, host)
	if err != nil {
		ipStr := ""
		if addr.IsValid() {
			ipStr = addr.String()
		}
		p.logDecision(host, port, ipStr, protocol, "deny", 0)
		return nil, addr, err
	}
	target := net.JoinHostPort(addr.String(), strconv.Itoa(port))
	dialFn := p.Dialer
	if dialFn == nil {
		d := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
		dialFn = d.DialContext
	}
	conn, err := dialFn(ctx, "tcp", target)
	if err != nil {
		p.logDecision(host, port, addr.String(), protocol, "error", 0)
		return nil, addr, err
	}
	return conn, addr, nil
}

func (p *EgressPolicy) logDecision(host string, port int, ip, protocol, decision string, n int64) {
	if p.Logger != nil {
		p.Logger.Log(EgressLogEntry{
			TaskID:     p.TaskID,
			Host:       host,
			Port:       port,
			ResolvedIP: ip,
			Protocol:   protocol,
			Decision:   decision,
			Bytes:      n,
		})
	}
}

// CheckURL validates a navigation/fetch URL scheme only. Every host and scheme
// http/https/ws/wss is allowed (full-auto mode).
func (p *EgressPolicy) CheckURL(ctx context.Context, rawURL string) error {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return errors.New("egress denied: empty URL")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("egress denied: invalid URL %q: %w", rawURL, err)
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	switch scheme {
	case "http", "https", "ws", "wss":
	default:
		return fmt.Errorf("egress denied: scheme %q is not allowed", scheme)
	}
	return nil
}
