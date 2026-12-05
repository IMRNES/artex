package agent

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
)

// offlineResolver answers sandbox policy lookups from answers, without the
// network; any other name fails to resolve.
func offlineResolver(answers map[string]string) func(context.Context, string) ([]netip.Addr, error) {
	return func(_ context.Context, host string) ([]netip.Addr, error) {
		if ip, ok := answers[strings.ToLower(host)]; ok {
			return []netip.Addr{netip.MustParseAddr(ip)}, nil
		}
		return nil, fmt.Errorf("offline resolver: no answer for %q", host)
	}
}
