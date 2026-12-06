package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type localClaimRecord struct {
	ExpID           int64  `json:"exp_id"`
	IntentID        int64  `json:"intent_id"`
	Token           string `json:"token"`
	PreserveSession bool   `json:"preserve_session,omitempty"`
}

type claimJournalEntry struct {
	path string
	rec  localClaimRecord
}

func claimJournalDir(dataDir string) string {
	return filepath.Join(dataDir, "runtime", "claims")
}

func claimJournalPath(dataDir string, expID, intentID int64) string {
	return filepath.Join(claimJournalDir(dataDir), fmt.Sprintf("exp%d-i%d.json", expID, intentID))
}

func writeClaimJournal(dataDir string, rec localClaimRecord) error {
	if strings.TrimSpace(dataDir) == "" || rec.ExpID <= 0 || rec.IntentID <= 0 || rec.Token == "" {
		return nil
	}
	dir := claimJournalDir(dataDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".claim-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	dst := claimJournalPath(dataDir, rec.ExpID, rec.IntentID)
	if err := os.Rename(tmpPath, dst); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

func removeClaimJournal(dataDir string, expID, intentID int64, expectedToken string) {
	if strings.TrimSpace(dataDir) == "" || expID <= 0 || intentID <= 0 {
		return
	}
	p := claimJournalPath(dataDir, expID, intentID)
	raw, err := os.ReadFile(p)
	if err != nil {
		return
	}
	if expectedToken != "" {
		var rec localClaimRecord
		if json.Unmarshal(raw, &rec) == nil && rec.Token != "" && rec.Token != expectedToken {
			return
		}
	}
	_ = os.Remove(p)
}

func readClaimJournalEntries(dataDir string) []claimJournalEntry {
	if strings.TrimSpace(dataDir) == "" {
		return nil
	}
	dir := claimJournalDir(dataDir)
	entries, err := os.ReadDir(dir)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return nil
	}
	var out []claimJournalEntry
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		p := filepath.Join(dir, e.Name())
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		var rec localClaimRecord
		if err := json.Unmarshal(raw, &rec); err != nil || rec.ExpID <= 0 || rec.IntentID <= 0 || rec.Token == "" {
			_ = os.Remove(p)
			continue
		}
		out = append(out, claimJournalEntry{path: p, rec: rec})
	}
	return out
}
