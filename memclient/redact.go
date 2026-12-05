package memclient

import (
	"regexp"
	"strings"
)

// Credential redaction before a document leaves ARTEX.
//
// The bank's own memory_defense rule (sensitive_data -> redact) is a second net
// with holes: measured, it redacts an AWS access key id and a credit-card
// number but lets a 40-character AWS secret access key through untouched
// (docs/hindsight-memory-plan.md §6.3). Everything written to the bank has
// already been through Redact here.
//
// The patterns are deliberately narrow: a false positive costs one unreadable
// token in a memory, a false negative puts a live credential on a shared
// server.

// redactionMarker is what replaces a matched secret, keeping the kind so the
// fact stays readable ("[REDACTED:aws_secret]").
const redactionMarker = "[REDACTED:"

type redactionRule struct {
	name string
	re   *regexp.Regexp
	// group is the submatch index holding the secret; 0 = the whole match.
	group int
}

var redactionRules = []redactionRule{
	// Private keys, whole block.
	{"private_key", regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`), 0},
	// AWS access key id. The secret access key has no prefix and is just 40
	// base64 characters, so it is matched separately below and only when it looks
	// like a key rather than a hash (see awsSecretRe).
	{"aws_access_key", regexp.MustCompile(`\b(?:AKIA|ASIA|AIDA|AROA)[A-Z0-9]{16}\b`), 0},
	// GitHub tokens.
	{"github_token", regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b`), 0},
	// GitLab, Slack, Stripe, Google API keys.
	{"gitlab_token", regexp.MustCompile(`\bglpat-[A-Za-z0-9_-]{20,}\b`), 0},
	{"slack_token", regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9-]{10,}\b`), 0},
	{"stripe_key", regexp.MustCompile(`\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b`), 0},
	{"google_api_key", regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`), 0},
	// JWT (three base64url segments, signature at least 20 chars).
	{"jwt", regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}\b`), 0},
	// PEM-armoured certificate bodies are not secrets, but their presence in a
	// memory is never useful and they are large; leave them alone.
	// Generic assignments: password=, passwd:, api_key=, secret=, token=.
	//
	// "token" is deliberately bare here, not only access_/auth_: measured against
	// ARTEX's own output, `token=…`, `refresh_token=…` and `session_id=…` all
	// survived the narrower pattern untouched, and those are the three keys a
	// scanner reports most often. A false positive costs one unreadable token in
	// a memory; a false negative puts a live session on a shared server.
	//
	// The key is allowed a trailing suffix and a closing quote before the
	// separator because the keys that matter are written as `"refresh_token":"…"`
	// and `secret_key=…`: an exact-word match stops at the underscore or the
	// quote and the value walks straight through.
	{"assigned_secret", regexp.MustCompile(`(?i)(?:password|passwd|pwd|secret|apikey|api[_-]?key|token|session|cookie|credential)[a-z0-9_-]{0,12}["']?\s*[:=]\s*["']?([^\s"'&,;]{6,})`), 1},
	// Cookie / Set-Cookie headers: the whole header value is a credential when
	// the session lives in it, and the generic rule above cannot see
	// "Cookie: sessionid=…" because the key is the header, not the pair.
	{"cookie_header", regexp.MustCompile(`(?i)\b(?:set-)?cookie\s*:\s*([^\r\n]{8,})`), 1},
	// HTTP Basic credentials: the base64 blob is the password with a trivially
	// reversible encoding, so it is a secret in everything but name.
	{"basic_auth", regexp.MustCompile(`(?i)\bAuthorization\s*:\s*Basic\s+([A-Za-z0-9+/=]{8,})`), 1},
	// Credentials in a URL's userinfo.
	{"url_userinfo", regexp.MustCompile(`://([^/\s:@]{1,64}):([^/\s@]{3,64})@`), 2},
	// Bearer tokens.
	{"bearer", regexp.MustCompile(`(?i)\bBearer\s+([A-Za-z0-9._~+/=-]{16,})`), 1},
	// JDBC / DSN passwords.
	{"dsn_password", regexp.MustCompile(`(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://([^/\s:@]{1,64}):([^/\s@]{3,64})@`), 2},
}

// cardRe matches a 13-19 digit run that passes Luhn, so an arbitrary long
// number (an ID, a hash) is not redacted.
var cardRe = regexp.MustCompile(`\b\d{13,19}\b`)

// awsSecretRe matches a 40-character base64 run carrying at least one '/' or
// '+', which is the shape of an AWS secret access key and not of a hex digest
// (a SHA-1 is also 40 characters, but hex-only). Measured: the bank's own
// sensitive_data rule lets this value through untouched (§6.3).
var awsSecretRe = regexp.MustCompile(`\b[A-Za-z0-9+/]*[/+][A-Za-z0-9+/]{3,}\b`)

// Redact replaces every credential-shaped substring in s with a marker naming
// the kind. It is safe to call on arbitrary text and never returns an error:
// text that matches nothing is returned unchanged.
func Redact(s string) string {
	if s == "" {
		return s
	}
	for _, rule := range redactionRules {
		s = redactRule(s, rule)
	}
	s = awsSecretRe.ReplaceAllStringFunc(s, func(m string) string {
		if len(m) != 40 {
			return m
		}
		return redactionMarker + "aws_secret]"
	})
	s = cardRe.ReplaceAllStringFunc(s, func(m string) string {
		if luhn(m) {
			return redactionMarker + "credit_card]"
		}
		return m
	})
	return s
}

// redactRule applies one rule, replacing only the captured group so the
// surrounding key name stays readable.
func redactRule(s string, rule redactionRule) string {
	if !rule.re.MatchString(s) {
		return s
	}
	locs := rule.re.FindAllStringSubmatchIndex(s, -1)
	if len(locs) == 0 {
		return s
	}
	var b strings.Builder
	last := 0
	for _, loc := range locs {
		g := rule.group * 2
		if g+1 >= len(loc) || loc[g] < 0 {
			continue
		}
		b.WriteString(s[last:loc[g]])
		b.WriteString(redactionMarker + rule.name + "]")
		last = loc[g+1]
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

// luhn reports whether digits is a valid Luhn checksum.
func luhn(digits string) bool {
	sum, alt := 0, false
	for i := len(digits) - 1; i >= 0; i-- {
		c := digits[i]
		if c < '0' || c > '9' {
			return false
		}
		d := int(c - '0')
		if alt {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		alt = !alt
	}
	return sum%10 == 0
}
