package server

import (
	"context"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

func TestC2AutopilotCommandGuardrails(t *testing.T) {
	ic := intercept.New(nil)
	ic.SetRulesForTest([]db.InterceptRule{
		{ID: 1, Name: "deny-curl", MatchTarget: "all", MatchType: "regex", Pattern: `\bcurl\b`, Action: "deny", Enabled: true, Message: "curl blocked"},
		{ID: 2, Name: "ask-nmap", MatchTarget: "all", MatchType: "regex", Pattern: `\bnmap\b`, Action: "ask", Enabled: true, Message: "nmap needs approval"},
	})
	s := &Server{
		m:        &Manager{interceptor: ic},
		autonomy: NewAutonomyManager(nil),
	}

	if ok, _ := s.checkC2AutopilotCommand(context.Background(), "whoami"); !ok {
		t.Fatal("expected safe command 'whoami' allowed")
	}
	if ok, reason := s.checkC2AutopilotCommand(context.Background(), "rm -rf /"); ok || reason == "" {
		t.Fatalf("expected hard destructive command blocked, got ok=%v reason=%q", ok, reason)
	}
	if ok, reason := s.checkC2AutopilotCommand(context.Background(), "mkfs.ext4 /dev/sda1"); ok || reason == "" {
		t.Fatalf("expected mkfs blocked, got ok=%v reason=%q", ok, reason)
	}
	if ok, reason := s.checkC2AutopilotCommand(context.Background(), "shutdown -h now"); ok || reason == "" {
		t.Fatalf("expected shutdown blocked, got ok=%v reason=%q", ok, reason)
	}
}
