package db

import (
	"database/sql"
	"reflect"
	"strings"
	"testing"
)

func settingsBatchDB(t *testing.T) *DB {
	t.Helper()
	raw, err := sql.Open("pgx", testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	raw.SetMaxOpenConns(1)
	if err := raw.Ping(); err != nil {
		SkipPGUnavailable(t, err)
	}
	// A connection-local table keeps these tests away from application settings.
	if _, err := raw.Exec(`CREATE TEMP TABLE settings (
key text PRIMARY KEY, value text NOT NULL CHECK (value <> '__reject__'),
updated_at timestamptz NOT NULL DEFAULT now())`); err != nil {
		t.Fatal(err)
	}
	return &DB{DB: raw}
}

func TestSetSettingsAtomicRollback(t *testing.T) {
	d := settingsBatchDB(t)
	if err := d.SetSettings(map[string]string{"a": "old", "z": "previous"}); err != nil {
		t.Fatal(err)
	}
	if err := d.SetSettings(map[string]string{"a": "new", "b": "inserted", "z": "__reject__"}); err == nil {
		t.Fatal("constraint failure should reject the entire patch")
	}
	got, err := d.GetSettings("a", "b", "z", "missing")
	if err != nil || !reflect.DeepEqual(got, map[string]string{"a": "old", "z": "previous"}) {
		t.Fatalf("partial patch survived rollback: %v, %v", got, err)
	}
	if err := d.SetSettings(map[string]string{"a": "new", "b": "inserted"}); err != nil {
		t.Fatal(err)
	}
	got, err = d.GetSettings("a", "b", "z")
	if err != nil || !reflect.DeepEqual(got, map[string]string{"a": "new", "b": "inserted", "z": "previous"}) {
		t.Fatalf("successful patch: %v, %v", got, err)
	}
}

func TestSettingsBatchSecretsAndReadFailure(t *testing.T) {
	d := settingsBatchDB(t)
	const key = "tavily_search_api_key"
	if err := d.SetSettings(map[string]string{key: "synthetic-secret", "plain": "visible"}); err != nil {
		t.Fatal(err)
	}
	var stored string
	if err := d.QueryRow(`SELECT value FROM settings WHERE key=$1`, key).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored == "" || strings.Contains(stored, "synthetic-secret") {
		t.Fatal("secret was not encrypted")
	}
	got, err := d.GetSettings(key, "plain", "missing")
	if err != nil || !reflect.DeepEqual(got, map[string]string{key: "synthetic-secret", "plain": "visible"}) {
		t.Fatalf("round trip: %v, %v", got, err)
	}
	if _, err := d.Exec(`UPDATE settings SET value=$1 WHERE key=$2`, "enc:v1:malformed", key); err != nil {
		t.Fatal(err)
	}
	if got, err := d.GetSettings(key, "plain"); err == nil || got != nil {
		t.Fatalf("corrupt secret must reject the snapshot: %v, %v", got, err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := d.GetSettings("plain"); err == nil {
		t.Fatal("closed database must not look like missing settings")
	}
}
