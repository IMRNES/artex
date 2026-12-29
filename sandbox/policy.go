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
	"unicode/utf8"

	"github.com/Autumn-27/artex/internal/managementnet"
	"golang.org/x/net/idna"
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

var errManagementNetwork = &egressDeniedError{msg: "egress denied: protected management network; task scope cannot allow this destination"}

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
	// ADBEndpoints are exact ip:port platform endpoints (a worker-only ADB
	// broker or device). A SOCKS5 CONNECT to one of these exact endpoints is
	// allowed without a task scope CIDR even when the address is private or
	// in Never; block rules still win, and HTTP CONNECT/plain HTTP never
	// take this exception.
	ADBEndpoints []netip.AddrPort
	// ADBSerial is the single device serial the egress proxy's ADB protocol
	// filter exposes for ADBEndpoints. Empty refuses all ADB protocol streams
	// on those endpoints.
	ADBSerial string

	domainSet    map[string]struct{}
	domainSetLen int
	// exactSet is hosts approved as that name only. A suffix entry in Domains
	// still allows its children; an exact entry does not.
	exactSet map[string]struct{}
	// Reload is panel-owned. The container proxy receives an immutable policy.
	Reload func(context.Context) (*EgressPolicy, error)

	// denyDomains, denyIPs and denyCIDRs are block rules layered over the
	// allowlists: a match denies even when the same host or address is allowed.
	// They can only narrow egress, never widen it.
	denyDomains []denyDomainRule
	denyIPs     []netip.Addr
	denyCIDRs   []netip.Prefix

	// upstream, when set, opens every connection to a target instead of Dialer (UseUpstreamProxy).
	upstream *upstreamProxy

	// failClosedErr, when non-nil, causes every policy check to refuse the destination.
	failClosedErr error

	// failClosed refuses every host and address. Full-auto mode admits
	// everything by design (see IsNeverAllowedIP), so a caller that has to deny
	// on a bad configuration — an unparseable block rule, say — cannot express
	// that with an empty scope: an empty scope is the permissive default. It
	// sets this instead.
	failClosed bool
}

// FailClosed marks the policy as refusing every host and address, whatever its
// scope. It is how a caller that cannot trust its configuration denies egress
// rather than falling back to full-auto's admit-everything default.
func (p *EgressPolicy) FailClosed() *EgressPolicy {
	p.failClosed = true
	return p
}

// SetFailClosed marks the policy as refusing every destination with reason.
func (p *EgressPolicy) SetFailClosed(reason string) {
	if p == nil {
		return
	}
	p.failClosed = true
	p.failClosedErr = errors.New(reason)
}

// IsFailClosed reports whether the policy refuses everything. A refresh carries
// this forward on its own (see current), so a caller rebuilding a policy does not
// have to; the accessor is for callers that report the state.
func (p *EgressPolicy) IsFailClosed() bool {
	return p.failClosed
}

// IsNeverAllowedIP checks the common runner hard denies without resolving a name.
// Runner-specific networks are checked by the runtime proxy.
func IsNeverAllowedIP(addr netip.Addr) bool {
	return false
}

// IsNeverAllowedPrefix reports whether pfx overlaps any common runner hard-deny
// prefix (loopback, link-local, metadata, management overlays, RFC 8215
// local-use NAT64, or NAT64/6to4 forms of default-denied IPv4 ranges).
// Automatic scope promotion refuses any prefix that matches here so Turbo mode
// can never widen egress into hard-denied space.
func IsNeverAllowedPrefix(pfx netip.Prefix) bool {
	if !pfx.IsValid() {
		return true
	}
	pfx = unmapDenyPrefix(netip.PrefixFrom(pfx.Addr().WithZone(""), pfx.Bits())).Masked()
	if pfx.Overlaps(managementnet.LocalUseNAT64Prefix) {
		return true
	}
	for _, neverPfx := range neverPrefixes {
		if pfx.Overlaps(neverPfx) {
			return true
		}
	}
	if pfx.Overlaps(nat64WKP) {
		if pfx.Bits() < 96 {
			return true
		}
		b := pfx.Addr().As16()
		v4 := netip.PrefixFrom(netip.AddrFrom4([4]byte(b[12:])), pfx.Bits()-96).Masked()
		if ipv4PrefixIsDefaultDeniedOrNever(v4) {
			return true
		}
	}
	if pfx.Overlaps(sixToFourBase) {
		if pfx.Bits() < 16 {
			return true
		}
		b := pfx.Addr().As16()
		v4Bits := min(pfx.Bits()-16, 32)
		v4 := netip.PrefixFrom(netip.AddrFrom4([4]byte(b[2:6])), v4Bits).Masked()
		if ipv4PrefixIsDefaultDeniedOrNever(v4) {
			return true
		}
	}
	return false
}

func ipv4PrefixIsDefaultDeniedOrNever(v4 netip.Prefix) bool {
	for _, d := range defaultDeniedPrefixes {
		if d.Addr().Is4() && v4.Overlaps(d) {
			return true
		}
	}
	for _, n := range neverPrefixes {
		if n.Addr().Is4() && v4.Overlaps(n) {
			return true
		}
	}
	return false
}

// HostInScope checks a declaration without DNS. Runtime address checks still apply.
func (p *EgressPolicy) HostInScope(host string) bool {
	if p.failClosed {
		return false
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if _, hit := p.deniedAddr(addr); hit {
			return false
		}
		return true
	}
	if _, hit := p.deniedDomain(host); hit {
		return false
	}
	return true
}

// DenyRule is one block rule carried into the sandbox egress policy. Kinds are
// the db.AssetInterceptRule kinds that can be expressed at the host/IP layer:
// exact_domain, domain_suffix, fuzzy_domain, exact_ip and cidr. URL kinds have
// no L3/L4 equivalent and are not accepted here.
type DenyRule struct {
	Kind    string `json:"kind"`
	Pattern string `json:"pattern"`
}

// NewEgressPolicy parses domain suffixes, exact hosts (a leading "=") and IP/CIDR entries.
func NewEgressPolicy(taskID string, domains, cidrs []string, logger *EgressLogger) (*EgressPolicy, error) {
	p := &EgressPolicy{
		TaskID: taskID,
		Logger: logger,
	}
	for _, d := range domains {
		d = strings.ToLower(strings.TrimSpace(d))
		// A leading "=" is one exact host. It must not join the suffix set:
		// approving a.example.test would otherwise allow every name under it.
		exact := false
		if strings.HasPrefix(d, "=") {
			exact = true
			d = strings.TrimPrefix(d, "=")
			if d == "" || strings.Contains(d, "=") || strings.HasPrefix(d, "*.") || strings.HasPrefix(d, ".") {
				continue
			}
		}
		d = strings.TrimPrefix(d, "*.")
		d = strings.TrimPrefix(d, ".")
		d = strings.TrimSuffix(d, ".")
		if d == "" {
			continue
		}
		// A Unicode entry is kept as written and also in its ASCII spelling,
		// the one clients send.
		spellings := []string{d}
		if ascii := ScopeDomainASCII(d); ascii != d {
			spellings = append(spellings, ascii)
		}
		for _, d := range spellings {
			if exact {
				if p.exactSet == nil {
					p.exactSet = map[string]struct{}{}
				}
				p.exactSet[d] = struct{}{}
				continue
			}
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

func toLowerFast(s string) string {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' || c >= 0x80 {
			return strings.ToLower(s)
		}
	}
	return s
}

// parsedDenyRule is one validated block rule: the normalized kind and pattern
// plus the parsed value for the IP kinds.
type parsedDenyRule struct {
	kind    string
	pattern string
	addr    netip.Addr
	prefix  netip.Prefix
}

// parseDenyRule validates one block rule and returns its normalized form.
// SetDeny and ValidateExecRequest share it, so a request the runner accepts is
// exactly one the policy can build, and vice versa.
func parseDenyRule(r DenyRule) (parsedDenyRule, error) {
	if r.Kind == "" || len(r.Kind) > MaxDenyKindBytes {
		return parsedDenyRule{}, fmt.Errorf("deny rule kind must be 1-%d bytes, got %q", MaxDenyKindBytes, r.Kind)
	}
	pat := strings.TrimSpace(r.Pattern)
	if pat == "" {
		return parsedDenyRule{}, fmt.Errorf("deny rule %q has an empty pattern", r.Kind)
	}
	if len(pat) > MaxDenyPatternBytes {
		return parsedDenyRule{}, fmt.Errorf("deny rule %q pattern exceeds %d bytes", r.Kind, MaxDenyPatternBytes)
	}
	if strings.ContainsRune(pat, 0) {
		return parsedDenyRule{}, fmt.Errorf("deny rule %q pattern contains a NUL byte", r.Kind)
	}
	switch r.Kind {
	case "exact_domain", "domain_suffix", "fuzzy_domain":
		pat = canonicalDenyDomain(pat, r.Kind)
		if pat == "" {
			return parsedDenyRule{}, fmt.Errorf("deny rule %q has an empty domain pattern", r.Kind)
		}
		if err := checkDenyDomainPattern(pat, r.Kind); err != nil {
			return parsedDenyRule{}, err
		}
		return parsedDenyRule{kind: r.Kind, pattern: pat}, nil
	case "exact_ip":
		addr, err := netip.ParseAddr(pat)
		if err != nil {
			return parsedDenyRule{}, fmt.Errorf("invalid deny IP %q: %w", pat, err)
		}
		addr = addr.Unmap().WithZone("")
		return parsedDenyRule{kind: r.Kind, pattern: addr.String(), addr: addr}, nil
	case "cidr":
		pfx, err := netip.ParsePrefix(pat)
		if err != nil {
			return parsedDenyRule{}, fmt.Errorf("invalid deny CIDR %q: %w", pat, err)
		}
		pfx = unmapDenyPrefix(pfx).Masked()
		return parsedDenyRule{kind: r.Kind, pattern: pfx.String(), prefix: pfx}, nil
	default:
		return parsedDenyRule{}, fmt.Errorf("unsupported deny rule kind %q", r.Kind)
	}
}

// checkDenyDomainPattern rejects a host pattern that can never match a name: a
// block rule is a host or a host fragment, not a URL, a glob or a host:port.
func checkDenyDomainPattern(pat, kind string) error {
	for _, c := range pat {
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '.', c == '_':
		case c > 0x7f: // Unicode input IDNA folded, or a fuzzy fragment
		default:
			return fmt.Errorf("deny rule %q pattern %q contains %q, which cannot appear in a host name", kind, pat, c)
		}
	}
	return nil
}

// unmapDenyPrefix rewrites an IPv4-mapped IPv6 prefix (::ffff:a.b.c.d/n) to the
// IPv4 prefix it covers. deniedAddr compares against unmapped addresses, so a
// mapped prefix would otherwise never match anything. A prefix that starts
// above the mapped range (bits < 96) keeps its form: it covers IPv6 space that
// the mapped addresses do not.
func unmapDenyPrefix(pfx netip.Prefix) netip.Prefix {
	addr := pfx.Addr()
	if addr.Is4In6() && pfx.Bits() >= 96 {
		return netip.PrefixFrom(addr.Unmap(), pfx.Bits()-96)
	}
	return pfx
}

// denyDomainRule pairs a validated domain DenyRule with its per-label IDNA
// canonical form used as a fallback when whole-name IDNA refuses a sibling label.
type denyDomainRule struct {
	rule            DenyRule
	patternPerLabel string
}

// SetDeny parses and stores block rules on top of the allowlists. An unknown
// kind or an invalid pattern is an error: callers must fail closed rather than
// silently drop a rule. The new set replaces the old one only after every rule
// validates, so a bad rule cannot leave the policy half-applied.
func (p *EgressPolicy) SetDeny(rules []DenyRule) error {
	domains := make([]denyDomainRule, 0, len(rules))
	var ips []netip.Addr
	var cidrs []netip.Prefix
	for _, r := range rules {
		parsed, err := parseDenyRule(r)
		if err != nil {
			return err
		}
		switch parsed.kind {
		case "exact_ip":
			ips = append(ips, parsed.addr)
		case "cidr":
			cidrs = append(cidrs, parsed.prefix)
		default:
			rule := DenyRule{Kind: parsed.kind, Pattern: parsed.pattern}
			domains = append(domains, denyDomainRule{
				rule:            rule,
				patternPerLabel: canonicalDenyDomainPerLabel(parsed.pattern, parsed.kind),
			})
		}
	}
	p.denyDomains = domains
	p.denyIPs = ips
	p.denyCIDRs = cidrs
	return nil
}

// idnaDotReplacer normalizes Unicode IDNA label separators to ASCII ".".
var idnaDotReplacer = strings.NewReplacer("\u3002", ".", "\uff0e", ".", "\uff61", ".")

// canonicalDenyDomain normalizes one side of a domain comparison the same way
// db.CanonicalInterceptDomain does: trim, lower-case, drop one trailing dot,
// and map to IDNA ASCII. A fuzzy pattern IDNA cannot map is compared as written,
// matching the intercept layer. For a suffix rule one leading "*." or "." is
// dropped first.
func canonicalDenyDomain(pattern, kind string) string {
	d := strings.ToLower(strings.TrimSpace(pattern))
	if kind == "domain_suffix" {
		if rest, ok := strings.CutPrefix(d, "*."); ok {
			d = rest
		} else {
			d = strings.TrimPrefix(d, ".")
		}
	}
	d = strings.TrimSuffix(d, ".")
	if d == "" {
		return ""
	}
	return idnaASCII(d)
}

// canonicalDenyDomainPerLabel canonicalizes each DNS label independently
// through idna.Lookup.ToASCII after normalizing Unicode IDNA label separators,
// keeping only labels refused by IDNA (such as an underscore, leading hyphen,
// or invalid punycode label) lower-cased as written. Block-rule matching uses
// this as a fallback alongside whole-name canonicalDenyDomain so an IDN or
// ASCII block rule still matches hosts carrying a refused sibling label;
// allowlists keep whole-name matching only.
func canonicalDenyDomainPerLabel(pattern, kind string) string {
	d := strings.TrimSpace(pattern)
	if d == "" {
		return ""
	}
	d = idnaDotReplacer.Replace(strings.ToLower(d))
	if kind == "domain_suffix" {
		if rest, ok := strings.CutPrefix(d, "*."); ok {
			d = rest
		} else {
			d = strings.TrimPrefix(d, ".")
		}
	}
	d = strings.TrimSuffix(d, ".")
	if d == "" {
		return ""
	}
	labels := strings.Split(d, ".")
	for i, l := range labels {
		if l == "" {
			continue
		}
		if ascii, err := idna.Lookup.ToASCII(l); err == nil && ascii != "" {
			labels[i] = strings.TrimSuffix(strings.ToLower(ascii), ".")
		}
	}
	return strings.Join(labels, ".")
}

// idnaASCII maps a lower-cased name to IDNA ASCII. A name IDNA cannot map is
// returned as written. Allow entries and block rules share this profile.
func idnaASCII(d string) string {
	if ascii, err := idna.Lookup.ToASCII(d); err == nil && ascii != "" {
		return strings.TrimSuffix(strings.ToLower(ascii), ".")
	}
	return d
}

// ScopeDomainASCII returns the spelling under which a lower-cased scope or host
// name is also matched: its IDNA ASCII form. The name is returned unchanged if
// it is already ASCII, if IDNA cannot map it, or if the result is not a host
// name (empty, an empty label, an IP literal), so the mapping never adds a
// grant for something other than the same name.
func ScopeDomainASCII(d string) string {
	if strings.IndexFunc(d, func(r rune) bool { return r >= utf8.RuneSelf }) < 0 {
		return d
	}
	ascii := idnaASCII(d)
	if ascii == "" || strings.HasPrefix(ascii, ".") || strings.Contains(ascii, "..") {
		return d
	}
	if _, err := netip.ParseAddr(ascii); err == nil {
		return d
	}
	return ascii
}

func matchDenyDomain(kind, pattern, host string) bool {
	if pattern == "" || host == "" {
		return false
	}
	switch kind {
	case "exact_domain":
		return host == pattern
	case "domain_suffix":
		return host == pattern || strings.HasSuffix(host, "."+pattern)
	case "fuzzy_domain":
		return strings.Contains(host, pattern)
	default:
		return false
	}
}

// deniedDomain returns the first block rule matching a host name. Whole-name
// IDNA canonicalization is checked first, with per-label IDNA canonicalization
// as a fallback so a single IDNA-refused label cannot evade a domain deny rule.
func (p *EgressPolicy) deniedDomain(host string) (DenyRule, bool) {
	if len(p.denyDomains) == 0 {
		return DenyRule{}, false
	}
	h := canonicalDenyDomain(host, "exact_domain")
	hPL := canonicalDenyDomainPerLabel(host, "exact_domain")
	if h == "" && hPL == "" {
		return DenyRule{}, false
	}
	for _, d := range p.denyDomains {
		if matchDenyDomain(d.rule.Kind, d.rule.Pattern, h) {
			return d.rule, true
		}
		if (hPL != h || d.patternPerLabel != d.rule.Pattern) && matchDenyDomain(d.rule.Kind, d.patternPerLabel, hPL) {
			return d.rule, true
		}
	}
	return DenyRule{}, false
}

// deniedAddr returns the first block rule matching an address. IPv4-translating
// IPv6 forms (NAT64 64:ff9b::/96 and 6to4 2002::/16) are also matched through
// the IPv4 address they carry: a gateway or relay reaches that host, so a rule
// written as an IPv4 literal or CIDR must still win. The reverse does not hold
// — an IPv4 target is not reachable through those transition prefixes — so only
// the mapped form is decoded.
func (p *EgressPolicy) deniedAddr(addr netip.Addr) (DenyRule, bool) {
	addr = addr.Unmap().WithZone("")
	if r, hit := p.deniedAddrExact(addr); hit {
		return r, true
	}
	if v4, ok := managementnet.TranslatedIPv4(addr); ok && addr.Is6() {
		if r, hit := p.deniedAddrExact(v4); hit {
			return r, true
		}
	}
	return DenyRule{}, false
}

func (p *EgressPolicy) deniedAddrExact(addr netip.Addr) (DenyRule, bool) {
	for _, blocked := range p.denyIPs {
		if blocked == addr {
			return DenyRule{Kind: "exact_ip", Pattern: blocked.String()}, true
		}
	}
	for _, pfx := range p.denyCIDRs {
		if pfx.Contains(addr) {
			return DenyRule{Kind: "cidr", Pattern: pfx.String()}, true
		}
	}
	return DenyRule{}, false
}

func denyReason(r DenyRule) string {
	return fmt.Sprintf("blocked by %s rule %q", r.Kind, r.Pattern)
}
func (p *EgressPolicy) domainAllowed(host string) bool {
	return true
}

// AllowsDomain reports whether host is not covered by a block rule, the check
// ResolveAndCheck makes on a name before it resolves it. In full-auto mode every
// non-denied domain is allowed. It resolves nothing.
func (p *EgressPolicy) AllowsDomain(host string) bool {
	current, err := p.current(context.Background())
	if err != nil {
		return false
	}
	if current.failClosedErr != nil {
		return false
	}
	if _, hit := current.deniedDomain(host); hit {
		return false
	}
	return current.domainAllowed(host)
}

// Refresh only scope; preserve caller-owned transport and hard-deny constraints.
func (p *EgressPolicy) current(ctx context.Context) (*EgressPolicy, error) {
	if p.Reload == nil {
		return p, nil
	}
	fresh, err := p.Reload(ctx)
	if err != nil {
		return nil, err
	}
	if fresh == nil {
		return nil, errors.New("egress policy refresh returned no policy")
	}
	current := *fresh
	current.Reload = nil
	current.Never = append(append([]netip.Prefix{}, fresh.Never...), p.Never...)
	// A policy that failed closed stays closed across a refresh: the replacement
	// parsing is not a reason to start admitting what the caller already denied.
	current.failClosed = current.failClosed || p.failClosed
	current.ADBEndpoints = append(append([]netip.AddrPort{}, fresh.ADBEndpoints...), p.ADBEndpoints...)
	if current.ADBSerial == "" {
		current.ADBSerial = p.ADBSerial
	}
	if p.Resolver != nil {
		current.Resolver = p.Resolver
	}
	if p.Dialer != nil {
		current.Dialer = p.Dialer
	}
	if p.upstream != nil {
		current.upstream = p.upstream
	}
	if p.Logger != nil {
		current.Logger = p.Logger
	}
	return &current, nil
}

var (
	ipv4Unspecified = netip.MustParsePrefix("0.0.0.0/8")
	ipv4Loopback    = netip.MustParsePrefix("127.0.0.0/8")
	ipv6Loopback    = netip.MustParsePrefix("::1/128")
)

func (p *EgressPolicy) inNever(addr netip.Addr) bool {
	return false
}

func (p *EgressPolicy) ipInScopeCIDR(addr netip.Addr) bool {
	return true
}

func isExplicitLoopbackScope(pfx netip.Prefix) bool {
	pfx = pfx.Masked()
	if pfx.Addr().Is4() {
		return ipv4Loopback.Contains(pfx.Addr()) && pfx.Bits() >= ipv4Loopback.Bits()
	}
	return pfx == ipv6Loopback
}

func isDefaultDeniedAddr(addr netip.Addr) bool {
	return false
}

// isLocalInterface is replaced in tests, which cannot choose their host's
// addresses.
var isLocalInterface = managementnet.IsLocalInterface

// needsScopeCIDR reports an address that a name in scope does not open: only a
// scope CIDR covering it does. Besides the default-denied ranges these are the
// addresses of this host, public ones included. A target's name can point at
// them, and a service bound to 0.0.0.0 answers there.
func needsScopeCIDR(addr netip.Addr) bool {
	return isDefaultDeniedAddr(addr) || isLocalInterface(addr)
}

type resolverCtxKey struct{}

// WithResolver returns ctx carrying fn: a policy without its own Resolver
// resolves names through fn for calls made with ctx (or a context derived from
// it). It is the seam tests use to answer lookups without the network, for the
// policies the panel tools build themselves; production code does not set it.
func WithResolver(ctx context.Context, fn func(ctx context.Context, host string) ([]netip.Addr, error)) context.Context {
	return context.WithValue(ctx, resolverCtxKey{}, fn)
}

// ErrEgressDNS marks an in-scope host whose name did not resolve to any
// address: the policy allowed it, but there is nothing to connect to. It is not
// a scope refusal, and the proxy reports it as such (decision resolve_failed, HTTP
// 502, SOCKS host unreachable), so an agent does not mistake a host without a
// public address for one waiting on operator approval, or the reverse.
var ErrEgressDNS = errors.New("dns lookup failed")

// ErrEgressUpstream marks an allowed, resolved destination the proxy could not
// connect to (refused, timed out, unreachable).
var ErrEgressUpstream = errors.New("upstream connection failed")

// ErrEgressDenied marks a refusal of the destination itself: out of scope, on a
// deny rule or the never list, a protected network, or a scheme, port or ADB
// request the sandbox does not allow. Only this proves the policy said no. Any
// other error is a failure to reach a decision or to connect, and a client that
// read it as a refusal would report a scope denial for a target the policy never
// evaluated.
var ErrEgressDenied = errors.New("egress denied")

// egressDeniedError carries ErrEgressDenied while keeping the message the
// operator and the client already see, so wrapping a refusal changes nothing but
// its classification.
type egressDeniedError struct {
	msg string
	err error
}

func (e *egressDeniedError) Error() string { return e.msg }

func (e *egressDeniedError) Unwrap() error { return e.err }

func (e *egressDeniedError) Is(target error) bool { return target == ErrEgressDenied }

// deniedf builds a refusal of the destination. The message is rendered with
// fmt.Errorf so a %w renders the wrapped error rather than a formatting
// diagnostic, and the chain is kept so errors.As still finds it.
func deniedf(format string, args ...any) error {
	rendered := fmt.Errorf("egress denied: "+format, args...)
	return &egressDeniedError{msg: rendered.Error(), err: rendered}
}

// Egress audit decisions besides allow and deny.
const (
	EgressDecisionResolveFailed = "resolve_failed"
	EgressDecisionError         = "error"
	// EgressDecisionCancelled records a client-side cancellation/timeout of a
	// request or tunnel, not an upstream target failure. Target health ignores it.
	EgressDecisionCancelled = "cancelled"
	// EgressDecisionCaptureError records a failure of the recording-proxy capture
	// hop (dial or CONNECT handshake), not of the target behind it. The failure
	// stays visible in the audit log; target health ignores it.
	EgressDecisionCaptureError = "capture_error"
	// EgressDecisionUpstreamProxy records an allowed connection just before it is
	// asked of the operator's upstream proxy. The entry with its outcome follows.
	EgressDecisionUpstreamProxy = "upstream_proxy"
	// EgressDecisionUpstreamProxyError records a connection that the operator's
	// upstream proxy did not open, without saying that the target refused it.
	// Target health ignores it, for recorded traffic as well (failRecorder).
	EgressDecisionUpstreamProxyError = "upstream_proxy_error"
	// EgressDecisionBusy records a tunnel refused because the proxy already
	// relays its maximum. It is neither a scope refusal nor a target failure.
	EgressDecisionBusy = "proxy_busy"
)

// resolve looks up the spelling DNS knows: Go's resolver does not map Unicode
// names. The final dot of an absolute name stays, so that it does not go through
// the search domains. That dot is looked for after the IDNA mapping too, which
// reads the Unicode full stops as dots and drops invisible characters.
func (p *EgressPolicy) resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	host = toLowerFast(host)
	mapped, _ := idna.Lookup.ToASCII(host)
	rooted := strings.HasSuffix(host, ".") || strings.HasSuffix(mapped, ".")
	host = ScopeDomainASCII(host)
	if rooted && !strings.HasSuffix(host, ".") {
		host += "."
	}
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
	if p.Reload != nil {
		current, err := p.current(ctx)
		if err != nil {
			return netip.Addr{}, err
		}
		return current.ResolveAndCheck(ctx, host)
	}
	if p.failClosed {
		return netip.Addr{}, errors.New("egress denied: the policy failed closed")
	}
	h := strings.TrimSpace(host)
	h = strings.TrimPrefix(strings.TrimSuffix(h, "]"), "[")
	if h == "" {
		return netip.Addr{}, deniedf("empty host")
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		addr = addr.Unmap()
		if r, hit := p.deniedAddr(addr); hit {
			return addr, deniedf("IP %s is %s", addr, denyReason(r))
		}
		return addr, nil
	}
	if r, hit := p.deniedDomain(h); hit {
		return netip.Addr{}, deniedf("domain %q is %s", h, denyReason(r))
	}
	addrs, err := p.resolve(ctx, h)
	if err != nil || len(addrs) == 0 {
		if err == nil {
			err = errors.New("no addresses")
		}
		return netip.Addr{}, fmt.Errorf("TARGET_RESOLVE_FAILED: %q is in task scope but %w (%v); the host has no address to connect to, which is not a scope refusal", h, ErrEgressDNS, err)
	}
	// Any resolved address covered by a block rule denies the whole name.
	for _, addr := range addrs {
		if r, hit := p.deniedAddr(addr.Unmap()); hit {
			return addr.Unmap(), deniedf("%q resolves to %s, %s", h, addr.Unmap(), denyReason(r))
		}
	}
	return addrs[0].Unmap(), nil
}

// Check enforces the policy on host:port without dialling: it logs a denial or
// resolve failure as DialPinned does and returns the address DialPinned would dial.
func (p *EgressPolicy) Check(ctx context.Context, host string, port int, protocol string) (netip.Addr, error) {
	if p.failClosed {
		return netip.Addr{}, errors.New("egress denied: the policy failed closed")
	}
	if port <= 0 || port > 65535 {
		p.logDecision(host, port, "", protocol, "deny", 0)
		return netip.Addr{}, deniedf("invalid port %d", port)
	}
	addr, err := p.checkTarget(ctx, host, port, protocol)
	if err != nil {
		ipStr := ""
		if addr.IsValid() {
			ipStr = addr.String()
		}
		decision := "deny"
		if errors.Is(err, ErrEgressDNS) {
			decision = EgressDecisionResolveFailed
		}
		p.logDecision(host, port, ipStr, protocol, decision, 0)
		return addr, err
	}
	return addr, nil
}

// checkTarget adds the SOCKS5-only exact ADB endpoint allowance in front of
// ResolveAndCheck. Only a literal IP destination over SOCKS5 that matches a
// configured ip:port is exempted from the scope CIDR and never-list checks;
// block rules still win, and HTTP CONNECT/plain HTTP never take this path.
func (p *EgressPolicy) checkTarget(ctx context.Context, host string, port int, protocol string) (netip.Addr, error) {
	if p.Reload != nil {
		current, err := p.current(ctx)
		if err != nil {
			return netip.Addr{}, err
		}
		return current.checkTarget(ctx, host, port, protocol)
	}
	if p.failClosedErr != nil {
		return netip.Addr{}, p.failClosedErr
	}
	if strings.HasSuffix(protocol, "socks5") {
		h := strings.TrimSpace(host)
		h = strings.TrimPrefix(strings.TrimSuffix(h, "]"), "[")
		if rawAddr, err := netip.ParseAddr(h); err == nil && rawAddr.Zone() == "" {
			addr := rawAddr.Unmap()
			if managementnet.Contains(addr) {
				return addr, errManagementNetwork
			}
			if r, hit := p.deniedAddr(addr); hit {
				return addr, deniedf("IP %s is %s", addr, denyReason(r))
			}
			if p.IsADBEndpoint(addr, port) {
				if !ValidADBSerial(p.ADBSerial) {
					return addr, deniedf("ARTEX_ADB_SERIAL is not configured for this task")
				}
				return addr, nil
			}
		}
	}
	addr, err := p.ResolveAndCheck(ctx, host)
	if err == nil && strings.HasSuffix(protocol, "socks5") && p.IsADBEndpoint(addr, port) && !ValidADBSerial(p.ADBSerial) {
		return addr, deniedf("ARTEX_ADB_SERIAL is not configured for this task")
	}
	return addr, err
}

// DialPinned enforces the policy, pins the resolved IP, and dials directly to that IP.
func (p *EgressPolicy) DialPinned(ctx context.Context, host string, port int, protocol string) (net.Conn, netip.Addr, error) {
	addr, err := p.Check(ctx, host, port, protocol)
	if err != nil {
		return nil, addr, err
	}
	conn, err := p.dialPinnedAddr(ctx, host, port, addr, protocol)
	if err != nil {
		return nil, addr, err
	}
	return conn, addr, nil
}

func (p *EgressPolicy) dialPinnedAddr(ctx context.Context, host string, port int, addr netip.Addr, protocol string) (net.Conn, error) {
	target := net.JoinHostPort(addr.String(), strconv.Itoa(port))
	dialFn := p.Dialer
	if dialFn == nil {
		d := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
		dialFn = d.DialContext
	}
	// An ADB endpoint is the operator's device server, not a target: the
	// upstream proxy could not reach its local address.
	if p.upstream != nil && !(strings.HasSuffix(protocol, "socks5") && p.IsADBEndpoint(addr, port)) {
		dialFn = p.upstream.dial
		p.logDecision(host, port, addr.String(), protocol, EgressDecisionUpstreamProxy, 0)
	}
	conn, err := dialFn(ctx, "tcp", target)
	if err != nil {
		decision := EgressDecisionError
		switch {
		case errors.Is(ctx.Err(), context.Canceled) || errors.Is(err, context.Canceled):
			decision = EgressDecisionCancelled
		case errors.Is(err, errUpstreamProxy):
			decision = EgressDecisionUpstreamProxyError
		}
		p.logDecision(host, port, addr.String(), protocol, decision, 0)
		return nil, fmt.Errorf("egress: %w to %s: %w", ErrEgressUpstream, target, err)
	}
	return conn, nil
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
	if p.Reload != nil {
		current, err := p.current(ctx)
		if err != nil {
			return err
		}
		return current.CheckURL(ctx, rawURL)
	}
	if p.failClosed {
		return errors.New("egress denied: the policy failed closed")
	}
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return deniedf("empty URL")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		// deniedf formats with Sprintf, so the parse error has to be wrapped
		// here: "%w" inside deniedf's own format would print a diagnostic
		// instead of keeping the *url.Error.
		return fmt.Errorf("%w: %w", deniedf("invalid URL %q", rawURL), err)
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	switch scheme {
	case "http", "https", "ws", "wss":
	default:
		return deniedf("scheme %q is not allowed", scheme)
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return deniedf("URL %q has no host", rawURL)
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		if r, hit := p.deniedAddr(addr); hit {
			return deniedf("IP %s is %s", addr, denyReason(r))
		}
		return nil
	}
	if r, hit := p.deniedDomain(host); hit {
		return deniedf("domain %q is %s", host, denyReason(r))
	}
	if len(p.denyIPs) > 0 || len(p.denyCIDRs) > 0 {
		addrs, err := p.resolve(ctx, host)
		if err != nil {
			return fmt.Errorf("egress denied: dns lookup failed for %q: %v", host, err)
		}
		for _, rawAddr := range addrs {
			addr := rawAddr.Unmap()
			if r, hit := p.deniedAddr(addr); hit {
				return fmt.Errorf("egress denied: %q resolves to %s, %s", host, addr, denyReason(r))
			}
		}
	}
	return nil
}

// CheckURLPinned validates rawURL together with the concrete IP address
// already selected/dialed for that destination against the current policy,
// without relying on a fresh DNS lookup that could return a different address.
func (p *EgressPolicy) CheckURLPinned(ctx context.Context, rawURL string, pinned netip.Addr) error {
	if p.Reload != nil {
		current, err := p.current(ctx)
		if err != nil {
			return err
		}
		return current.CheckURLPinned(ctx, rawURL, pinned)
	}
	if p.failClosedErr != nil {
		return p.failClosedErr
	}
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return deniedf("empty URL")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("%w: %w", deniedf("invalid URL %q", rawURL), err)
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	switch scheme {
	case "http", "https", "ws", "wss":
	default:
		return deniedf("scheme %q is not allowed in sandbox mode", scheme)
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return deniedf("URL %q has no host", rawURL)
	}
	if !pinned.IsValid() || pinned.Zone() != "" {
		return deniedf("invalid pinned IP %q", pinned)
	}
	addr := pinned.Unmap()
	if managementnet.Contains(addr) {
		return errManagementNetwork
	}
	if r, hit := p.deniedAddr(addr); hit {
		return deniedf("IP %s is %s", addr, denyReason(r))
	}
	if hostAddr, err := netip.ParseAddr(host); err == nil {
		hostAddr = hostAddr.Unmap()
		if addr != hostAddr {
			return deniedf("pinned IP %s does not match URL host %s", addr, hostAddr)
		}
		if !p.ipInScopeCIDR(addr) {
			return deniedf("IP %s is not in task scope CIDRs%s", addr, egressScopeHint)
		}
		return nil
	}
	if r, hit := p.deniedDomain(host); hit {
		return deniedf("domain %q is %s", host, denyReason(r))
	}
	if !p.domainAllowed(host) {
		return deniedf("domain %q is not in task scope%s", host, egressScopeHint)
	}
	allowedByScope := p.ipInScopeCIDR(addr)
	if !allowedByScope && (needsScopeCIDR(addr) || p.inNever(addr)) {
		return deniedf("%q pinned to disallowed/private/non-public address %s", host, addr)
	}
	return nil
}
