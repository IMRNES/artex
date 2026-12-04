package survey

import "testing"

func TestPlatformsMetadata(t *testing.T) {
	if len(Platforms) != 3 {
		t.Fatalf("expected 3 platforms, got %d", len(Platforms))
	}
	for _, p := range Platforms {
		if labels[p] == "" {
			t.Fatalf("missing label for platform %q", p)
		}
		if syntax[p] == "" {
			t.Fatalf("missing syntax for platform %q", p)
		}
	}
}

func TestNewService(t *testing.T) {
	svc := NewService(nil, t.TempDir())
	if svc == nil {
		t.Fatal("expected non-nil Service")
	}
	if svc.http == nil {
		t.Fatal("expected non-nil http.Client")
	}
	for _, p := range Platforms {
		if svc.mu[p] == nil {
			t.Fatalf("expected mutex for platform %q", p)
		}
	}
}
