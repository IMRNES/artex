package server

// gate.go — stealth entry point (ported from the sentinel gate.ts, MIT): once the
// console is exposed to the public internet or a large network, reconnaissance engines
// (FOFA and the like) fingerprint it simply by fetching the home page. gate's job is
// not authentication (that is JWT's job) but to keep strangers from knowing a console
// is here at all:
//   - Once enabled, every request without a valid cookie (login page / API / SSE
//     included) returns a bare 404 except /api/health — no redirect, no login page,
//     no fingerprint;
//   - Each activation generates a random token (or the operator supplies one);
//     visiting /<token> plants the HMAC cookie and redirects to /, after which
//     everything works normally;
//   - The cookie is an HMAC of the token (domain-separated), so the server is
//     stateless; rotating the token invalidates all of them at once.
// Off by default (an internal deployment has no such threat); the settings page
// toggles, views and rotates the token.

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"github.com/Autumn-27/artex/server/perm"
	"log"
	"math/big"
	"net"
	"net/http"
	"strings"
	"time"
)

const (
	gateCookieName = "artex-gate"
	gateHMACLabel  = "artex-gate-v1"
	gateTokenLen   = 12 // 72 bits of URL-safe characters
)

// gateEnabled / gateToken live in settings; enabled defaults to false.
func (s *Server) gateConfig() (enabled bool, token string) {
	// 5s cache: the gate middleware reads this on every request, so it must not hit the DB each time (audit fix: 2 DB reads per request).
	s.gateMu.Lock()
	defer s.gateMu.Unlock()
	if time.Since(s.gateCacheAt) < 5*time.Second {
		return s.gateCacheEnabled, s.gateCacheToken
	}
	enabled, token = false, ""
	if s.m.pg != nil {
		if v, ok, _ := s.m.pg.GetSetting("gate.enabled"); ok {
			enabled = v == "true" || v == "1"
		}
		if v, ok, _ := s.m.pg.GetSetting("gate.token"); ok {
			token = v
		}
	}
	s.gateCacheAt, s.gateCacheEnabled, s.gateCacheToken = time.Now(), enabled, token
	return enabled, token
}

// invalidateGateCache makes toggles/rotations take effect immediately (otherwise wait up to 5s).
func (s *Server) invalidateGateCache() {
	s.gateMu.Lock()
	s.gateCacheAt = time.Time{}
	s.gateMu.Unlock()
}

func (s *Server) setGateEnabled(on bool) (string, error) {
	_, token := s.gateConfig()
	if on && token == "" {
		token = newGateToken()
		if err := s.m.pg.SetSetting("gate.token", token); err != nil {
			return "", err
		}
	}
	if err := s.m.pg.SetSetting("gate.enabled", boolStr(on)); err != nil {
		return "", err
	}
	s.invalidateGateCache()
	return token, nil
}

func (s *Server) rotateGateToken() (string, error) {
	token := newGateToken()
	if err := s.m.pg.SetSetting("gate.token", token); err != nil {
		return "", err
	}
	s.invalidateGateCache()
	return token, nil
}

func newGateToken() string {
	const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	b := make([]byte, gateTokenLen)
	for i := range b {
		n, err := rand.Int(rand.Reader, big.NewInt(63))
		if err != nil {
			b[i] = chars[i%len(chars)]
			continue
		}
		b[i] = chars[int(n.Int64())%len(chars)]
	}
	return string(b)
}

// gateCookieValue: hex of HMAC-SHA256(serverKey, label|token).
// The cookie does not carry the token itself; after rotation all old cookies become invalid.
func (s *Server) gateCookieValue(token string) string {
	mac := hmac.New(sha256.New, s.jwtKey)
	mac.Write([]byte(gateHMACLabel + "|" + token))
	return hex.EncodeToString(mac.Sum(nil))
}

func (s *Server) gateCookieValid(r *http.Request, token string) bool {
	c, err := r.Cookie(gateCookieName)
	if err != nil || c.Value == "" {
		return false
	}
	want := s.gateCookieValue(token)
	return subtle.ConstantTimeCompare([]byte(c.Value), []byte(want)) == 1
}

// gateMiddleware wraps the whole root handler. See the file header comment for the semantics.
func (s *Server) gateMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Security response headers (added by the black-box self-audit; the outermost
		// layer covers static/API/gate responses alike):
		// XCTO stops MIME sniffing / Referrer-Policy stops the token leaking via Referer.
		// XFO cannot be a global DENY — the /function/c2 top bar embeds the same-origin
		// Classic console in an iframe (/api/tools/c2/classic/page), which would be
		// refused outright. Use CSP frame-ancestors instead: only same-origin may embed,
		// and external sites still cannot iframe this platform.
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "frame-ancestors 'self'")
		enabled, token := s.gateConfig()
		if !enabled || token == "" || r.URL.Path == "/api/health" {
			next.ServeHTTP(w, r)
			return
		}
		if s.gateCookieValid(r, token) {
			next.ServeHTTP(w, r)
			return
		}
		if s.gateInternalRequest(r) {
			next.ServeHTTP(w, r)
			return
		}
		// Entry path: plant the cookie then redirect. Constant-time comparison (same standard as cookie validation) prevents character-by-character probing.
		if subtle.ConstantTimeCompare([]byte(strings.Trim(r.URL.Path, "/")), []byte(token)) == 1 {
			http.SetCookie(w, &http.Cookie{
				Name:     gateCookieName,
				Value:    s.gateCookieValue(token),
				Path:     "/",
				MaxAge:   30 * 24 * 3600,
				HttpOnly: true,
				SameSite: http.SameSiteLaxMode,
			})
			http.Redirect(w, r, "/", http.StatusFound)
			return
		}
		// Everything else gets a bare 404: no login page, no redirect, no Server header fingerprint.
		http.NotFound(w, r)
	})
}

// ---------- HTTP (these routes sit behind gate: reaching them means gate was passed or is off) ----------

func (s *Server) registerGateRoutes(mux *apiMux) {
	s.handle(mux, "GET /api/gate", perm.Authenticated, s.gateGet)
	s.handle(mux, "PUT /api/gate", perm.Authenticated, s.gateSet)
}

func (s *Server) gateGet(w http.ResponseWriter, r *http.Request) {
	enabled, token := s.gateConfig()
	writeJSON(w, 200, map[string]any{"enabled": enabled, "token": token})
}

func (s *Server) gateSet(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Enabled *bool `json:"enabled"`
		Rotate  bool  `json:"rotate"`
	}
	if err := decode(w, r, &body); err != nil {
		writeErr(w, 400, "invalid request body")
		return
	}
	enabled, token := s.gateConfig()
	switch {
	case body.Rotate:
		t, err := s.rotateGateToken()
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		token = t
		enabled = true
		log.Printf("[gate] token rotated (all old cookies are now invalid)")
	case body.Enabled != nil:
		t, err := s.setGateEnabled(*body.Enabled)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		enabled, token = *body.Enabled, t
		if enabled {
			log.Printf("[gate] stealth entry point enabled")
		} else {
			log.Printf("[gate] stealth entry point disabled")
		}
	}
	writeJSON(w, 200, map[string]any{"enabled": enabled, "token": token})
}

// gateInternalRequest recognises the local agent's loopback API calls and lets
// them through. port_scan / dir_scan / fingerprint are implemented by the agent
// calling the platform toolbox over loopback HTTP; once the gate is on those
// requests carry no gate cookie and would get a bare 404, surfacing as
// "scan failed to start: HTTP 404: 404 page not found".
//
// The test is deliberately strict: the peer must be loopback, must carry no
// reverse-proxy/edge header (nginx always writes X-Forwarded-For/X-Real-IP,
// Cloudflare writes CF-Connecting-IP), and the path must be under the toolbox
// API prefix. Those endpoints still require the internal bearer token.
func (s *Server) gateInternalRequest(r *http.Request) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err != nil {
		host = r.RemoteAddr
	}
	switch host {
	case "127.0.0.1", "::1", "::ffff:127.0.0.1":
	default:
		return false
	}
	for _, h := range []string{"X-Forwarded-For", "X-Real-IP", "CF-Connecting-IP", "X-Forwarded-Proto"} {
		if strings.TrimSpace(r.Header.Get(h)) != "" {
			return false
		}
	}
	return strings.HasPrefix(r.URL.Path, "/api/tools/")
}
