package server

import (
	"testing"

	"github.com/Autumn-27/artex/c2client"
)

// Clearing the saved token must actually clear the effective config. The previous sync patched
// the live default instead of rebuilding it, so an operator who wiped the field kept the old
// credential in effect until the next restart — a reset that silently did not reset.
func TestApplyC2ConfigClearedTokenDoesNotSurvive(t *testing.T) {
	t.Setenv("GOC2_TOKEN", "")
	t.Setenv("GOC2_URL", "")
	c2client.SetDefault(c2client.Config{})

	// Simulate a token having been applied earlier in the process lifetime.
	c2client.SetDefault(c2client.Config{BaseURL: "http://172.25.0.1:18400", Token: "stale-token"})
	if got := c2client.CurrentOrDefault().Token; got != "stale-token" {
		t.Fatalf("precondition failed: token = %q", got)
	}

	// Both settings present but empty: the effective config must lose the stale token.
	applyC2Config("", true, "", true)

	if got := c2client.CurrentOrDefault().Token; got != "" {
		t.Fatalf("clearing the token left %q in effect; a cleared credential must not survive", got)
	}
	if got := c2client.CurrentOrDefault().BaseURL; got == "" {
		t.Fatal("BaseURL must fall back to the built-in default, not become empty")
	}
}

// Clearing the saved setting must fall back to the env value, the documented second tier.
func TestApplyC2ConfigClearedSettingFallsBackToEnv(t *testing.T) {
	t.Setenv("GOC2_TOKEN", "env-token")
	t.Setenv("GOC2_URL", "http://env-host:18400")
	c2client.SetDefault(c2client.Config{BaseURL: "http://172.25.0.1:18400", Token: "stale-token"})

	applyC2Config("", false, "", false)

	got := c2client.CurrentOrDefault()
	if got.Token != "env-token" {
		t.Fatalf("token = %q, want the env value after clearing the setting", got.Token)
	}
	if got.BaseURL != "http://env-host:18400" {
		t.Fatalf("BaseURL = %q, want the env value", got.BaseURL)
	}
}

// A saved setting must win over the environment.
func TestApplyC2ConfigSavedSettingBeatsEnv(t *testing.T) {
	t.Setenv("GOC2_TOKEN", "env-token")
	t.Setenv("GOC2_URL", "http://env-host:18400")
	c2client.SetDefault(c2client.Config{})

	applyC2Config("http://saved-host:18400/", true, "saved-token", true)

	got := c2client.CurrentOrDefault()
	if got.Token != "saved-token" {
		t.Fatalf("token = %q, want the saved value", got.Token)
	}
	if got.BaseURL != "http://saved-host:18400" {
		t.Fatalf("BaseURL = %q, want the saved value with the trailing slash trimmed", got.BaseURL)
	}
}
