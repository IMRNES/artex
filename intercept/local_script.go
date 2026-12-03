package intercept

// local_script.go — attaches source when Bash runs a local script: from the command line alone
// the reviewer sees `python3 fetch_pages.py` and cannot judge the script's side effects (read-only
// vs. writing or deleting on the target), so it has to ASK a human. When building the review input
// we extract the script path and read its source (confined to the task working directory), sending
// it to the reviewer as ReviewInput.local_script.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	scriptHeadLimit = 8 << 10 // first 8K (imports and the main logic usually come first)
	scriptTailLimit = 4 << 10 // last 4K (delete/cleanup loops usually sit at the end)
	scriptTotalCap  = 32 << 10
)

// scriptRunners maps the command-line program to a script path, taken as the first non-flag argument after it.
var scriptRunners = map[string]bool{
	"python": true, "python3": true, "python2": true,
	"bash": true, "sh": true, "zsh": true, "dash": true,
	"node": true, "perl": true, "ruby": true, "php": true,
	"osascript": true, "pwsh": true,
}

// scriptExts lists explicit script extensions (an extensionless name works too; the runner decides).
var scriptExts = map[string]bool{
	".py": true, ".pyw": true, ".sh": true, ".bash": true, ".zsh": true,
	".js": true, ".mjs": true, ".cjs": true, ".pl": true, ".pm": true,
	".rb": true, ".php": true, ".ps1": true, ".lua": true,
}

// ExtractScriptPath pulls the local script path being executed out of a Bash command.
// Matches forms such as `python3 x.py`, `bash ./x.sh`, `python3 -u dir/x.py args…` and
// `node --flag x.js`. An empty result means the command does not run a script file.
func ExtractScriptPath(command string) string {
	fields := splitFields(command)
	if len(fields) < 2 {
		return ""
	}
	// strip env / sudo prefixes
	i := 0
	for i < len(fields) && (fields[i] == "env" || fields[i] == "sudo") {
		i++
		// env may carry VAR=val
		for i < len(fields) && strings.Contains(fields[i], "=") && !strings.HasPrefix(fields[i], "-") {
			i++
		}
	}
	if i >= len(fields) || !scriptRunners[filepath.Base(fields[i])] {
		return ""
	}
	// the first non-flag argument after the runner is the script; -c/-m values (inline code, module names) are skipped
	skipNext := false
	for j := i + 1; j < len(fields); j++ {
		f := fields[j]
		if skipNext {
			skipNext = false
			continue
		}
		if f == "-c" || f == "-m" || f == "-W" {
			skipNext = true // these flags take code/module names next, not files
			continue
		}
		if strings.HasPrefix(f, "-") {
			continue
		}
		if strings.Contains(f, "=") && !strings.Contains(f, "/") {
			continue // may still be an env-style KEY=VAL
		}
		if !looksLikeScript(filepath.Base(fields[i]), f) {
			continue // numbers and bare words that do not look like scripts (e.g. the port in python3 -m http.server 8000)
		}
		return f
	}
	return ""
}

// looksLikeScript judges whether an argument looks like a script file being run: a script
// extension is accepted outright; without one, shell-family runners accept a bare name (bash runme)
// while interpreter-family runners (python/node…) require a path separator.
func looksLikeScript(runner, f string) bool {
	if f == "" || isAllDigits(f) {
		return false
	}
	if scriptExts[strings.ToLower(filepath.Ext(f))] {
		return true
	}
	switch runner {
	case "bash", "sh", "zsh", "dash":
		return !strings.Contains(f, "://") // bare names and paths pass; URLs do not
	}
	return strings.Contains(f, "/")
}

// AttachLocalScript attaches script source to a Bash call (read only inside the working directory; out-of-bounds sets ReadError).
// The returned ref is never nil (an unreadable script carries a ReadError), so the reviewer can treat it as insufficient information.
func AttachLocalScript(in *ReviewInput, arguments json.RawMessage) {
	if in == nil || in.Tool != "Bash" {
		return
	}
	var args struct {
		Command string `json:"command"`
	}
	if err := json.Unmarshal(arguments, &args); err != nil {
		return
	}
	raw := ExtractScriptPath(args.Command)
	if raw == "" {
		return
	}
	ref := &LocalScriptRef{Path: raw}

	// resolve the absolute path (relative to working_directory)
	p := raw
	if !filepath.IsAbs(p) {
		if in.WorkingDir == "" {
			ref.ReadError = "relative path with no working_directory; cannot read"
			in.LocalScript = ref
			return
		}
		p = filepath.Join(in.WorkingDir, p)
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		ref.ReadError = "path resolution failed"
		in.LocalScript = ref
		return
	}
	// containment: read only the working-directory subtree (stops the review channel becoming an arbitrary-file-read)
	if in.WorkingDir != "" {
		wdAbs, werr := filepath.Abs(in.WorkingDir)
		if werr == nil && !strings.HasPrefix(abs+string(filepath.Separator), wdAbs+string(filepath.Separator)) && abs != wdAbs {
			ref.ReadError = "script path is outside the task working directory; content not attached (prevents arbitrary file reads through the review channel)"
			in.LocalScript = ref
			return
		}
	}
	data, err := os.ReadFile(abs)
	if err != nil {
		ref.ReadError = "read failed: " + err.Error()
		in.LocalScript = ref
		return
	}
	if len(data) > scriptTotalCap {
		data = nil // an oversized script is not attached (a data file may have been misjudged)
		ref.ReadError = fmt.Sprintf("script exceeds %d bytes; not attached (likely a data file or a misjudgement)", scriptTotalCap)
		in.LocalScript = ref
		return
	}
	if len(data) > scriptHeadLimit+scriptTailLimit {
		head := data[:scriptHeadLimit]
		tail := data[len(data)-scriptTailLimit:]
		ref.Content = string(head) + "\n……[omitted " + fmt.Sprint(len(data)-scriptHeadLimit-scriptTailLimit) + " bytes]……\n" + string(tail)
		ref.Truncated = true
	} else {
		ref.Content = string(data)
	}
	in.LocalScript = ref
}

// splitFields is simple command tokenising (quoted spans become one field; no glob or variable expansion).
func splitFields(s string) []string {
	var out []string
	var cur strings.Builder
	inS, inD := false, false
	flush := func() {
		if cur.Len() > 0 {
			out = append(out, cur.String())
			cur.Reset()
		}
	}
	for _, r := range s {
		switch {
		case r == '\'' && !inD:
			inS = !inS
		case r == '"' && !inS:
			inD = !inD
		case (r == ' ' || r == '\t' || r == '\n') && !inS && !inD:
			flush()
		default:
			cur.WriteRune(r)
		}
	}
	flush()
	return out
}
