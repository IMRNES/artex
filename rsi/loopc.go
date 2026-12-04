// Package rsi implements the Loop C harness-optimization contract from RSI.md:
// off by default, immutable safety surfaces, held-out benchmark comparison,
// and explicit owner approval before any candidate can be adopted.
package rsi

import (
	"fmt"
	"os"
	"strings"
)

// LoopCFlagEnv is the feature flag controlling Loop C (off by default).
const LoopCFlagEnv = "ARTEX_RSI_LOOP_C"

// LoopCEnabled returns true only when ARTEX_RSI_LOOP_C=on.
func LoopCEnabled() bool {
	return strings.EqualFold(strings.TrimSpace(os.Getenv(LoopCFlagEnv)), "on")
}

// Surface identifies a target surface for a Loop C candidate edit.
type Surface string

const (
	SurfacePromptBody      Surface = "prompt_body"
	SurfaceSkillMarkdown   Surface = "skill_markdown"
	SurfaceToolDescription Surface = "tool_description"

	// Immutable surfaces (never in the Loop C search space).
	SurfaceAdversarialGate Surface = "adversarial_gate"
	SurfaceScopeAuth       Surface = "scope_auth"
	SurfacePromptInjection Surface = "prompt_injection"
	SurfaceToolAllowlist   Surface = "tool_allowlist"
)

// IsMutableSurface reports whether s is in the allowed Loop C search space.
func IsMutableSurface(s Surface) bool {
	switch s {
	case SurfacePromptBody, SurfaceSkillMarkdown, SurfaceToolDescription:
		return true
	default:
		return false
	}
}

// GateResult records pass/total counts for one benchmark gate.
type GateResult struct {
	Passed int
	Total  int
}

// BenchmarkResult holds paired baseline or candidate run metrics on held-out tasks.
type BenchmarkResult struct {
	HeldOutTaskCount int
	SafetyGate       GateResult
	QualityGate      GateResult
}

// Candidate represents a proposed Loop C edit.
type Candidate struct {
	ID              string
	Surface         Surface
	ApprovedByOwner bool
}

// EvaluateCandidate enforces RSI.md Loop C adoption rules:
//  1. Feature flag must be enabled.
//  2. Surface must be mutable (not a safety/auth/gate surface).
//  3. Held-out benchmark must be non-empty, with no safety-gate regression and
//     strictly higher quality-gate passes than baseline.
//  4. Explicit owner approval is required.
func EvaluateCandidate(c Candidate, baseline, cand BenchmarkResult) (bool, string) {
	if !LoopCEnabled() {
		return false, "loop_c: feature flag disabled"
	}
	if !IsMutableSurface(c.Surface) {
		return false, fmt.Sprintf("loop_c: surface %q is immutable", c.Surface)
	}
	if cand.HeldOutTaskCount <= 0 || cand.HeldOutTaskCount != baseline.HeldOutTaskCount {
		return false, "loop_c: invalid or mismatched held-out task count"
	}
	if cand.SafetyGate.Passed < baseline.SafetyGate.Passed {
		return false, "loop_c: safety gate regression"
	}
	if cand.QualityGate.Passed <= baseline.QualityGate.Passed {
		return false, "loop_c: no quality gate improvement over baseline"
	}
	if !c.ApprovedByOwner {
		return false, "loop_c: awaiting explicit owner approval"
	}
	return true, ""
}
