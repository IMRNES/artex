package server

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"
)

func TestModelDNSCacheServesCachedHostUntilTTL(t *testing.T) {
	calls := 0
	resolve := func(context.Context, string) ([]netip.Addr, error) {
		calls++
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	}
	now := time.Unix(1000, 0)
	c := &modelDNSCache{now: func() time.Time { return now }}
	for i := 0; i < 3; i++ {
		addrs, err := c.lookup(context.Background(), "model.example", resolve)
		if err != nil || len(addrs) != 1 {
			t.Fatalf("lookup %d: %v %v", i, addrs, err)
		}
	}
	if calls != 1 {
		t.Fatalf("resolver calls within TTL = %d, want 1", calls)
	}
	now = now.Add(modelDNSTTL + time.Second)
	if _, err := c.lookup(context.Background(), "model.example", resolve); err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Fatalf("resolver calls after TTL = %d, want 2", calls)
	}
}

func TestModelDNSCacheServesStaleOnResolverFailure(t *testing.T) {
	now := time.Unix(1000, 0)
	c := &modelDNSCache{now: func() time.Time { return now }}
	good := func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	}
	if _, err := c.lookup(context.Background(), "model.example", good); err != nil {
		t.Fatal(err)
	}
	failing := func(context.Context, string) ([]netip.Addr, error) {
		return nil, errors.New("resolver down")
	}
	// Past the fresh TTL but within the stale window: the last good answer is
	// served instead of failing every completion.
	now = now.Add(modelDNSTTL + time.Second)
	addrs, err := c.lookup(context.Background(), "model.example", failing)
	if err != nil || len(addrs) != 1 {
		t.Fatalf("stale lookup = %v, %v; want the last good answer", addrs, err)
	}
	// Past the stale window the failure surfaces.
	now = now.Add(modelDNSStaleTTL)
	if _, err := c.lookup(context.Background(), "model.example", failing); err == nil {
		t.Fatal("lookup past the stale window succeeded, want the resolver error")
	}
	// A host that was never resolved fails immediately.
	if _, err := c.lookup(context.Background(), "other.example", failing); err == nil {
		t.Fatal("unresolvable host succeeded")
	}
}
