package server

// c2_bridge.go — bridge between C2 and the FORANG core system:
//   1) AI analyses C2 command output → automatically identifies security issues → submits them to the
//      vulnerability hub (findings)
//   2) AI queries the knowledge base (kb_search) while planning → injects past experience → avoids
//      duplicate reconnaissance

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"
)

// ---- 1) AI finding analyser ----

// c2FindingPrompt has the AI analyse command output and extract security findings.
const c2FindingPrompt = `You are a security analyst. Analyse the following penetration testing command output and identify security findings worth recording.

Rules:
1. Output only a JSON array; each element is one security finding:
[{"title":"finding title","severity":"critical|high|medium|low","class":"vulnerability class","description":"description","evidence":"key evidence (excerpt of the command output)"}]
2. Severity: leaked credentials / remote code execution / successful privilege escalation = critical; unauthorised access / exposed sensitive information = high; configuration weakness = medium; information disclosure = low
3. Only report findings backed by real evidence (explicit credentials/paths/configuration in the output); do not speculate
4. At most 3 entries
5. If the output contains no security issues, output []

` + c2UntrustedFindingRule + `

` + c2JSONTail

// C2Finding is a finding extracted by the AI.
type C2Finding struct {
	Title       string `json:"title"`
	Severity    string `json:"severity"`
	Class       string `json:"class"`
	Description string `json:"description"`
	Evidence    string `json:"evidence"`
}

// c2AnalyzeAndReport: AI analyses the output → findings → submit to the vulnerability hub.
func (s *Server) c2AnalyzeAndReport(ctx context.Context, sessionID, hostname, cmd, output string) {
	if strings.TrimSpace(output) == "" {
		return
	}
	// LLM analysis
	profileID := s.reviewerProfileID()
	if profileID == 0 {
		if p, err := s.m.pg.ActiveProfile(); err == nil && p != nil {
			profileID = p.ID
		}
	}
	prov, llmCfg, ok := s.providerForProfile(profileID)
	if !ok {
		return
	}
	llmCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	prompt := fmt.Sprintf("Host: %s\nCommand: %s\nOutput:\n%s\n\n%s\nAnalyse this and extract security findings:", hostname, cmd, truncateStr(output, 3000), c2UntrustedFindingRule)
	raw, err := streamCollectText(llmCtx, prov, c2FindingPrompt, prompt, collectBudget(llmCfg, defaultCollectMaxTokens))
	if err != nil {
		return
	}
	// strip code fences
	raw = strings.TrimSpace(raw)
	if i := strings.Index(raw, "["); i >= 0 {
		if j := strings.LastIndex(raw, "]"); j > i {
			raw = raw[i : j+1]
		}
	}
	var findings []C2Finding
	if err := json.Unmarshal([]byte(raw), &findings); err != nil || len(findings) == 0 {
		return
	}
	// submit to the vulnerability hub (findings table)
	for _, f := range findings {
		if f.Title == "" {
			continue
		}
		if f.Severity == "" {
			f.Severity = "low"
		}
		if f.Class == "" {
			f.Class = "C2 finding"
		}
		_, _ = s.m.PG().Exec(`INSERT INTO findings (task_id, vulnclass, name, severity, summary, evidence)
			VALUES (0, $1, $2, $3, $4, $5)`,
			f.Class, f.Title, f.Severity,
			truncateStr(fmt.Sprintf("C2 session %s (%s): %s\n\nCommand: %s\nEvidence: %s",
				sessionID[:12], hostname, f.Description, cmd, truncateStr(f.Evidence, 500)), 2000),
			truncateStr(f.Evidence, 2000))
		s.c2Audit(sessionID, hostname, "auto_finding", fmt.Sprintf("[%s] %s", f.Severity, f.Title))
	}
}

// ---- 2) Knowledge base linkage ----

// c2AIPlanWithKB is the enhanced AI planner: injects knowledge base experience.
func (s *Server) c2AIPlanWithKB(sessionID, instruction string) (string, error) {
	// fetch the graph context
	graphCtx := s.c2GraphContext(sessionID)

	// query the knowledge base (cached, 5 minute TTL)
	kbCtx := s.c2KBSearchCached(instruction)

	profileID := s.reviewerProfileID()
	if profileID == 0 {
		if p, err := s.m.pg.ActiveProfile(); err == nil && p != nil {
			profileID = p.ID
		}
	}
	prov, llmCfg, ok := s.providerForProfile(profileID)
	if !ok {
		return "", fmt.Errorf("LLM unavailable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// plan cache (similar instructions are reused within 2 minutes)
	cacheKey := fmt.Sprintf("%s|%s", sessionID, instruction)
	planCacheMu.RLock()
	if entry, ok := planCache[cacheKey]; ok && time.Now().Before(entry.expires) {
		planCacheMu.RUnlock()
		return entry.plan, nil
	}
	planCacheMu.RUnlock()

	userPrompt := fmt.Sprintf(`Current graph context:
%s

%s

User instruction: %s

Plan the commands to execute (draw on the knowledge base experience and avoid reconnaissance already covered by existing nodes):`, graphCtx, kbCtx, instruction)
	result, err := streamCollectText(ctx, prov, c2AISystemPrompt, userPrompt, collectBudget(llmCfg, defaultCollectMaxTokens))
	if err == nil {
		planCacheMu.Lock()
		planCache[cacheKey] = planCacheEntry{plan: result, expires: time.Now().Add(planCacheTTL)}
		planCacheMu.Unlock()
	}
	return result, err
}

// ---- 3) Webshell password encryption ----

// ---- Webshell password encryption (v2, self-audit refactor 1950/1935, 2026-11-04) ----
// Old implementation: repeating-key XOR + FNV-1a masquerading as MD5 key derivation (the comment
// claimed AES-GCM), with the key derived from the PG DSN and a hardcoded "forang-default-key"
// fallback when the DSN was missing — deterministic, unsalted, and the ciphertext could be brute
// forced offline. It is now AES-256-GCM: the key is 32 bytes generated with crypto/rand on first
// use and stored base64-encoded in settings(webshell_secret), unique per deployment.
//
// Ciphertext format: "aes:" + base64(nonce[12] || ciphertext||tag).
// Read compatibility: the old "enc:" (XOR ciphertext) and even older plaintext remain readable
// as-is (the decrypt side dispatches on the prefix); the next save upgrades to AES.

var (
	wsAesKeyOnce sync.Once
	wsAesKeyVal  []byte
	wsAesKeyErr  error
)

// wsAesKey returns (or generates on first use) this deployment's webshell encryption key.
func (s *Server) wsAesKey() ([]byte, error) {
	wsAesKeyOnce.Do(func() {
		if v, ok, _ := s.m.PG().GetSetting("webshell_secret"); ok {
			if raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(v)); err == nil && len(raw) == 32 {
				wsAesKeyVal = raw
				return
			}
		}
		raw := make([]byte, 32)
		if _, err := rand.Read(raw); err != nil {
			wsAesKeyErr = fmt.Errorf("failed to generate webshell key: %w", err)
			return
		}
		if err := s.m.PG().SetSetting("webshell_secret", base64.StdEncoding.EncodeToString(raw)); err != nil {
			wsAesKeyErr = fmt.Errorf("failed to persist webshell key: %w", err)
			return
		}
		wsAesKeyVal = raw
	})
	return wsAesKeyVal, wsAesKeyErr
}

// wsEncryptPassword encrypts a webshell password with AES-256-GCM.
func (s *Server) wsEncryptPassword(plain string) string {
	if plain == "" {
		return ""
	}
	key, err := s.wsAesKey()
	if err != nil {
		log.Printf("[webshell] encryption failed (refusing to store plaintext): %v", err)
		return "" // on encryption failure, rather lose the password than store plaintext
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return ""
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return ""
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return ""
	}
	return "aes:" + base64.StdEncoding.EncodeToString(gcm.Seal(nonce, nonce, []byte(plain), nil))
}

// wsDecryptPassword decrypts: aes: (v2 GCM) / enc: (v1 XOR, read compatibility) / no prefix (legacy plaintext).
func (s *Server) wsDecryptPassword(enc string) string {
	if enc == "" {
		return ""
	}
	if !strings.HasPrefix(enc, "aes:") && !strings.HasPrefix(enc, "enc:") {
		return enc // legacy plaintext for compatibility
	}
	if strings.HasPrefix(enc, "aes:") {
		raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(enc, "aes:"))
		if err != nil {
			return ""
		}
		key, kerr := s.wsAesKey()
		if kerr != nil {
			return ""
		}
		blk, err := aes.NewCipher(key)
		if err != nil {
			return ""
		}
		gcm, err := cipher.NewGCM(blk)
		if err != nil {
			return ""
		}
		if len(raw) < gcm.NonceSize() {
			return ""
		}
		plain, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], nil)
		if err != nil {
			return "" // wrong key / corrupted ciphertext
		}
		return string(plain)
	}
	// v1 XOR read compatibility (decrypt only; no new enc: ciphertext is produced)
	hexStr := strings.TrimPrefix(enc, "enc:")
	b := make([]byte, len(hexStr)/2)
	for i := 0; i < len(hexStr); i += 2 {
		fmt.Sscanf(hexStr[i:i+2], "%02x", &b[i/2])
	}
	key := wsLegacyKey(s)
	out := make([]byte, len(b))
	for i := range b {
		out[i] = b[i] ^ key[i%len(key)]
	}
	return string(out)
}

// wsLegacyKey is the old XOR key (used only to decrypt historical enc: ciphertext, never for encryption).
func wsLegacyKey(s *Server) []byte {
	dsn := ""
	if cfg, ok, _ := s.m.PG().GetSetting("database_dsn"); ok {
		dsn = cfg
	}
	if dsn == "" {
		dsn = "forang-default-key"
	}
	sum := md5Sum(dsn)
	return []byte(sum[:16])
}

func md5Sum(s string) string {
	h := fmt.Sprintf("%x", simpleHash(s))
	for len(h) < 32 {
		h += h
	}
	return h[:32]
}

func simpleHash(s string) uint64 {
	var h uint64 = 14695981039346656037
	for _, c := range s {
		h ^= uint64(c)
		h *= 1099511628211
	}
	return h
}
