package server

// consent.go — Authorization acknowledgement (ported from Sentinel consent.ts, MIT): compliance record for offensive security tooling.
// Semantics: a successful login does not mean the tool is usable; the hash of the current acknowledgement text (including its version)
// must already have been confirmed by this account, otherwise login returns 403 consent_required and the frontend shows the text and
// asks for a checkbox → POST /api/auth/consent records {user, hash, at} → retry login. Changing the text (shape version bump) requires
// every account to confirm again. Sentinel accepts either bilingual text; FORANG has one text, so the hash is simply sha256(text).

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"time"
)

// ConsentShape text version: changing the text must bump this number, otherwise old confirmations are still treated as valid.
const consentShape = 1

const consentTextZh = `FORANG is an offensive security testing platform. I acknowledge that: I will use this platform for penetration testing and vulnerability verification only against targets for which I hold written authorization; I will not use this platform to conduct intrusion, scanning, password cracking or any other attack against any system without authorization; I am aware of the relevant provisions of Article 27 of the Cybersecurity Law and of Articles 285, 286 and 287-2 of the Criminal Law, and I accept sole responsibility for all consequences arising from any improper use.`

func consentHash() string {
	h := sha256.Sum256([]byte(string(rune('0'+consentShape)) + "|" + consentTextZh))
	return hex.EncodeToString(h[:])
}

func (s *Server) consentRecordKey() string { return "consent.accepted." + consentHash() }

// consentAcceptedFor: the settings record "consent.accepted.<hash>" = "<user>|<RFC3339>".
// Once any account confirms the same hash it is valid for this machine (Sentinel semantics: the acknowledgement is bound to this deployment;
// change the text to require re-confirmation). For a single-user platform (FORANG) this is simplest; the record still names who confirmed it and when.
func (s *Server) consentAccepted() (user, at string, ok bool) {
	if s.m.pg == nil {
		return "", "", false
	}
	v, found, _ := s.m.pg.GetSetting(s.consentRecordKey())
	if !found || v == "" {
		return "", "", false
	}
	parts := split2(v, "|")
	return parts[0], parts[1], true
}

func split2(s, sep string) [2]string {
	var out [2]string
	for i := 0; i < len(s); i++ {
		if string(s[i]) == sep {
			out[0], out[1] = s[:i], s[i+1:]
			return out
		}
	}
	out[0] = s
	return out
}

// GET /api/auth/consent — the frontend login page fetches the text and the confirmation state (no auth required).
func (s *Server) authConsentGet(w http.ResponseWriter, r *http.Request) {
	user, at, ok := s.consentAccepted()
	writeJSON(w, 200, map[string]any{
		"shape":       consentShape,
		"hash":        consentHash(),
		"text":        consentTextZh,
		"accepted":    ok,
		"accepted_by": user,
		"accepted_at": at,
	})
}

// POST /api/auth/consent — record the confirmation (no JWT needed: this happens before login; being able to reach this machine counts as
// the deployer themselves / a trusted internal network, consistent with Sentinel — the value of the acknowledgement is the record, not the block).
func (s *Server) authConsentPost(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Acknowledged bool `json:"acknowledged"`
	}
	if err := decode(w, r, &body); err != nil || !body.Acknowledged {
		writeErr(w, 400, "acknowledged=true is required")
		return
	}
	user := "FORANG"
	if s.m.pg == nil {
		writeErr(w, 503, "data source temporarily unavailable")
		return
	}
	rec := user + "|" + time.Now().Format(time.RFC3339)
	if err := s.m.pg.SetSetting(s.consentRecordKey(), rec); err != nil {
		writeErr(w, 500, "save failed: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// consentEnforced is the pre-login gate (called by authLogin).
func (s *Server) consentEnforced() bool {
	_, _, ok := s.consentAccepted()
	return !ok
}
