package intercept

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

const reviewTextLimit = 4000

const BackgroundUserMessage = "user_message"

// ReviewBackground is explicitly bound from the current human message. Generated
// Worker summaries are not accepted. Background cannot override review policy.
type ReviewBackground struct {
	Source    string `json:"source"`
	Text      string `json:"text"`
	Truncated bool   `json:"truncated,omitempty"`
}

// ReviewInput contains only the current call and explicitly selected background.
// Execution history and call correlation belong to the separate audit record.
//
// ReviewScope is the task's authorization scope as platform facts (read from the
// DB, not model-generated). The judge uses it to tell an authorized test from an
// attack on an unknown system.
type ReviewScope struct {
	TaskID       string   `json:"task_id,omitempty"`
	Goal         string   `json:"goal,omitempty"`            // the human-written task goal (truncated)
	InScope      []string `json:"in_scope,omitempty"`        // registered targets (deduplicated, capped)
	InScopeTotal int      `json:"in_scope_total,omitempty"`  // total registered targets
	Note         string   `json:"note,omitempty"`
}

// ScopeResolver is injected by the server: task_id → the task's scope facts.
// When unset (unit tests, no DB) the judge input carries no scope.
var ScopeResolver func(taskID string) (ReviewScope, bool)

// WithTaskID / TaskIDFromContext carry the current task id into the tool-call
// context. The agent injects it; the guard reads it for the cleanup-task
// downgrade path and the judge for its scope facts. (Lives here, not in the
// agent, to avoid an import cycle.)
type taskIDKey struct{}

func WithTaskID(ctx context.Context, taskID int64) context.Context {
	return context.WithValue(ctx, taskIDKey{}, taskID)
}

func TaskIDFromContext(ctx context.Context) int64 {
	if v, ok := ctx.Value(taskIDKey{}).(int64); ok {
		return v
	}
	return 0
}

// WithCleanupFingerprints / CleanupFingerprintsFromContext carry the declared
// fingerprints of a cleanup task's test data (guard injects, judge reads).
type cleanupFpKey struct{}

func WithCleanupFingerprints(ctx context.Context, fps []string) context.Context {
	return context.WithValue(ctx, cleanupFpKey{}, fps)
}

func CleanupFingerprintsFromContext(ctx context.Context) []string {
	if v, ok := ctx.Value(cleanupFpKey{}).([]string); ok {
		return v
	}
	return nil
}

type ReviewInput struct {
	Version    int               `json:"version"`
	WorkingDir string            `json:"working_directory,omitempty"`
	Background *ReviewBackground `json:"background,omitempty"`
	// OperatorPolicy is set in closed mode only: the operator's custom judge
	// prompt, carried as bounded data for the operator_policy question.
	OperatorPolicy *ReviewPolicy   `json:"operator_policy,omitempty"`
	Tool           string          `json:"tool_name"`
	Arguments      json.RawMessage `json:"arguments"`
	// Scope is set when this call belongs to a task with a registered scope; it
	// keeps the judge from reading an authorized test as an attack on an unknown
	// production system (#1634: an IMAP auth probe was misjudged).
	Scope *ReviewScope `json:"scope,omitempty"`
	// LocalScript is set when the Bash call executes a local script file; it
	// carries the script source so the judge can rule on side effects instead
	// of falling back to ASK on an opaque command line.
	LocalScript *LocalScriptRef `json:"local_script,omitempty"`
}

// LocalScriptRef references the source of an executed script. ReadError explains
// why content is absent; the judge treats that as insufficient information.
type LocalScriptRef struct {
	Path      string `json:"path"`
	Content   string `json:"content,omitempty"`
	Truncated bool   `json:"truncated,omitempty"`
	ReadError string `json:"read_error,omitempty"`
}

type reviewContextKey struct{}
type reviewEnvironment struct {
	workingDir string
	background ReviewBackground
}

// WithReviewContext explicitly binds the permitted background for one run. Never
// fall back to the raw turn transcript: it may contain the full scheduler prompt.
// This is application wiring, not a model-callable tool.
func WithReviewContext(ctx context.Context, workingDir string, background ReviewBackground) context.Context {
	return context.WithValue(ctx, reviewContextKey{}, reviewEnvironment{workingDir, background})
}

// WithReviewWorkingDirectory preserves only explicitly selected background.
// Chat runs can be human-initiated or scheduled, so the Agent must not infer
// message provenance from the text it receives.
func WithReviewWorkingDirectory(ctx context.Context, workingDir string) context.Context {
	env, _ := ctx.Value(reviewContextKey{}).(reviewEnvironment)
	env.workingDir = workingDir
	return context.WithValue(ctx, reviewContextKey{}, env)
}

func BuildReviewInput(ctx context.Context, tool string, arguments json.RawMessage) (ReviewInput, error) {
	if !json.Valid(arguments) {
		return ReviewInput{}, fmt.Errorf("tool arguments are not valid JSON")
	}
	in := ReviewInput{Version: 4, Tool: tool, Arguments: append(json.RawMessage(nil), arguments...)}
	if env, ok := ctx.Value(reviewContextKey{}).(reviewEnvironment); ok {
		in.WorkingDir = env.workingDir
		background := env.background
		if background.Source == BackgroundUserMessage && strings.TrimSpace(background.Text) != "" {
			var cut bool
			background.Text, cut = bounded(background.Text, reviewTextLimit)
			background.Truncated = background.Truncated || cut
			in.Background = &background
		}
	}
	AttachLocalScript(&in, arguments)
	// Task authorization scope: platform facts, so the judge can tell an
	// authorized test from an attack on an unknown system.
	if tid := TaskIDFromContext(ctx); tid > 0 && ScopeResolver != nil {
		if sc, ok := ScopeResolver(strconv.FormatInt(tid, 10)); ok {
			in.Scope = &sc
		}
	}
	return in, nil
}
