package db

import "testing"

func TestNormalizeUsernameNFC(t *testing.T) {
	// NFD: "e" + combining acute accent (U+0301) -> NFC: "é" (U+00E9)
	nfd := "  cafe\u0301  "
	want := "caf\u00e9"
	if got := NormalizeUsername(nfd); got != want {
		t.Fatalf("NormalizeUsername(%q) = %q, want %q", nfd, got, want)
	}
	if err := validUsername(nfd); err != nil {
		t.Fatalf("validUsername(%q) unexpected error: %v", nfd, err)
	}
	if err := validUsername("   "); err == nil {
		t.Fatal("expected error for blank username")
	}
}
