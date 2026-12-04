package guard

import (
	"fmt"
	"strings"
	"time"
)

// RoEPolicy defines structured Rules of Engagement authorization boundaries
// (host allow/deny patterns, allowed ports, and active time window).
type RoEPolicy struct {
	AllowedHosts    []string
	DeniedHosts     []string
	AllowedPorts    []int
	TimeWindowStart *time.Time
	TimeWindowEnd   *time.Time
}

// Check evaluates whether targeting (host, port) at `now` is within the RoE.
func (p RoEPolicy) Check(host string, port int, now time.Time) (bool, string) {
	if p.TimeWindowStart != nil && now.Before(*p.TimeWindowStart) {
		return false, fmt.Sprintf("roe: outside active window (starts %s)", p.TimeWindowStart.Format(time.RFC3339))
	}
	if p.TimeWindowEnd != nil && now.After(*p.TimeWindowEnd) {
		return false, fmt.Sprintf("roe: outside active window (ended %s)", p.TimeWindowEnd.Format(time.RFC3339))
	}

	h := strings.ToLower(strings.TrimSpace(host))
	for _, pat := range p.DeniedHosts {
		if matchHostPattern(h, pat) {
			return false, fmt.Sprintf("roe: host %q matches denied pattern %q", host, pat)
		}
	}
	if len(p.AllowedHosts) > 0 {
		matched := false
		for _, pat := range p.AllowedHosts {
			if matchHostPattern(h, pat) {
				matched = true
				break
			}
		}
		if !matched {
			return false, fmt.Sprintf("roe: host %q not in allowed scope", host)
		}
	}
	if len(p.AllowedPorts) > 0 && port > 0 {
		portOK := false
		for _, ap := range p.AllowedPorts {
			if ap == port {
				portOK = true
				break
			}
		}
		if !portOK {
			return false, fmt.Sprintf("roe: port %d not in allowed ports", port)
		}
	}
	return true, ""
}

func matchHostPattern(host, pattern string) bool {
	pat := strings.ToLower(strings.TrimSpace(pattern))
	if pat == "" {
		return false
	}
	if strings.HasPrefix(pat, "*.") {
		suffix := pat[1:] // ".example.com"
		return strings.HasSuffix(host, suffix) && len(host) > len(suffix)
	}
	return host == pat
}
