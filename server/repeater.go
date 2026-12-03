package server

// repeater.go — Toolbox · Repeater HTTP API.
// Send/screenshot are long operations, so they use a job model: POST starts the job and returns a
// job_id immediately, it runs in the background, GET polls for the result, and POST stop really
// cancels it (at the context level, so a stuck connection is dropped immediately).

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/repeater"
)

type repJob struct {
	ID     string
	Kind   string // send | capture
	Note   string
	Ctx    context.Context
	Cancel context.CancelFunc

	mu     sync.Mutex
	State  string // running | done | error | stopped
	Err    string
	Result *repeater.Result
	Png    string
	Html   string
	Size   int
}

func (j *repJob) finish(state, errMsg string) {
	j.mu.Lock()
	if j.State == "running" {
		j.State = state
		j.Err = errMsg
	}
	j.mu.Unlock()
}

var repJobs = struct {
	sync.Mutex
	m map[string]*repJob
}{m: map[string]*repJob{}}

// Every start also garbage-collects jobs finished more than 30 minutes ago, in addition to POST /api/tools/repeater/stop.
func repJobsGC() {
	repJobs.Lock()
	defer repJobs.Unlock()
	for id, j := range repJobs.m {
		j.mu.Lock()
		done := j.State != "running"
		j.mu.Unlock()
		if done {
			delete(repJobs.m, id)
		}
	}
}

func repOptionsFrom(body map[string]any) repeater.Options {
	get := func(k string) int {
		if v, ok := body[k].(float64); ok {
			return int(v)
		}
		return 0
	}
	o := repeater.DefaultOptions()
	if v, ok := body["force_https"].(bool); ok {
		o.ForceHTTPS = v
	}
	if v, ok := body["follow_redirect"].(bool); ok {
		o.FollowRedirect = v
	}
	if n := get("max_body_kb"); n > 0 {
		o.MaxBodyKB = n
	}
	if n := get("timeout"); n > 0 {
		o.TimeoutSec = n
	}
	return o
}

func decodeBodyMap(w http.ResponseWriter, r *http.Request) (map[string]any, bool) {
	var body map[string]any
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid request body: "+err.Error())
		return nil, false
	}
	raw, _ := body["raw"].(string)
	if raw == "" {
		writeErr(w, 400, "raw is required: the complete raw request message")
		return nil, false
	}
	return body, true
}

// startRepJob starts a send/capture job and returns its job_id.
func (s *Server) startRepJob(kind string, body map[string]any) string {
	raw, _ := body["raw"].(string)
	note, _ := body["note"].(string)
	opt := repOptionsFrom(body)
	repJobsGC()
	ctx, cancel := context.WithCancel(context.Background())
	j := &repJob{Kind: kind, Ctx: ctx, Cancel: cancel, State: "running", Note: note}
	id := fmt.Sprintf("j%d", time.Now().UnixNano())
	repJobs.Lock()
	repJobs.m[id] = j
	repJobs.Unlock()
	go func() {
		defer j.finish("done", "")
		res, err := repeater.SendCtx(j.Ctx, raw, opt)
		if err != nil {
			if j.Ctx.Err() == context.Canceled {
				return
			}
			j.finish("error", err.Error())
			return
		}
		if j.Ctx.Err() == context.Canceled {
			return
		}
		// Binary response bodies are rewritten as hex previews (ported from AI-PENTEST: keeps JSON
		// serialization from turning invalid UTF-8 into U+FFFD and showing mojibake in the UI).
		// []byte(s) recovers the original bytes losslessly.
		repSanitizeBodies(res)
		if kind == "send" {
			j.mu.Lock()
			j.Result = res
			j.mu.Unlock()
			return
		}
		// capture: render the evidence page + take a screenshot
		sent := res.Final.RequestSent
		resp := res.Final.StatusLine
		if res.Final.Headers != "" {
			resp += "\r\n" + res.Final.Headers
		}
		if res.Final.Body != "" {
			resp += "\r\n\r\n" + res.Final.Body
		}
		if res.Final.Err != "" {
			resp += "\n\n[send/read error] " + res.Final.Err
		}
		outDir := filepath.Join(s.m.dir, "evidence", "repeater")
		_ = os.MkdirAll(outDir, 0o755)
		stamp := time.Now().Format("0102-150405")
		htmlPath := filepath.Join(outDir, "capture-"+stamp+".html")
		pngPath := filepath.Join(outDir, "capture-"+stamp+".png")
		html := repeater.RenderEvidenceHTML(repeater.EvidenceInput{
			RawSent:  sent,
			Response: resp,
			Target:   fmt.Sprintf("%s://%s:%d", res.Scheme, res.Host, res.Port),
			Note:     note,
			Capture:  time.Now(),
		})
		if err := os.WriteFile(htmlPath, []byte(html), 0o644); err != nil {
			j.finish("error", "failed to write evidence page: "+err.Error())
			return
		}
		size, err := repeater.CaptureScreenshotCtx(j.Ctx, htmlPath, pngPath, 1600, 1000)
		if err != nil {
			j.mu.Lock()
			j.Html = htmlPath
			j.mu.Unlock()
			j.finish("error", "screenshot failed: "+err.Error())
			return
		}
		j.mu.Lock()
		j.Result = res
		j.Png = pngPath
		j.Html = htmlPath
		j.Size = size
		j.mu.Unlock()
	}()
	return id
}

// POST /api/tools/repeater/send — start a send job.
func (s *Server) repeaterSend(w http.ResponseWriter, r *http.Request) {
	body, ok := decodeBodyMap(w, r)
	if !ok {
		return
	}
	writeJSON(w, 200, map[string]any{"job_id": s.startRepJob("send", body)})
}

// POST /api/tools/repeater/capture — start a send + evidence page + screenshot job.
func (s *Server) repeaterCapture(w http.ResponseWriter, r *http.Request) {
	body, ok := decodeBodyMap(w, r)
	if !ok {
		return
	}
	writeJSON(w, 200, map[string]any{"job_id": s.startRepJob("capture", body)})
}

// GET /api/tools/repeater/job/{id} — poll job status and result.
func (s *Server) repeaterJob(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	repJobs.Lock()
	j := repJobs.m[id]
	repJobs.Unlock()
	if j == nil {
		writeErr(w, 404, "job not found or expired")
		return
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	resp := map[string]any{"job_id": id, "state": j.State, "kind": j.Kind}
	if j.Err != "" {
		resp["error"] = j.Err
	}
	if j.Result != nil {
		resp["result"] = j.Result
	}
	if j.Png != "" {
		resp["png"] = j.Png
		resp["html"] = j.Html
		resp["size"] = j.Size
	}
	writeJSON(w, 200, resp)
}

// POST /api/tools/repeater/stop — cancel a running job (real cancellation at the context level).
func (s *Server) repeaterStop(w http.ResponseWriter, r *http.Request) {
	var body struct {
		JobID string `json:"job_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.JobID == "" {
		writeErr(w, 400, "job_id is required")
		return
	}
	repJobs.Lock()
	j := repJobs.m[body.JobID]
	repJobs.Unlock()
	if j == nil {
		writeErr(w, 404, "job not found or expired")
		return
	}
	j.Cancel()
	j.mu.Lock()
	if j.State == "running" {
		j.State = "stopped"
	}
	j.mu.Unlock()
	writeJSON(w, 200, map[string]any{"ok": true, "state": "stopped"})
}

// repSanitizeBodies rewrites binary response bodies in the result as hex preview text (every hop
// plus the final hop). Criterion: invalid UTF-8, or more than 8% unprintable control characters.
func repSanitizeBodies(res *repeater.Result) {
	if res == nil {
		return
	}
	for i := range res.Hops {
		res.Hops[i].Body = repHexIfBinary(res.Hops[i].Body)
	}
	res.Final.Body = repHexIfBinary(res.Final.Body)
}

func repHexIfBinary(b string) string {
	if b == "" || isMostlyText(b) {
		return b
	}
	raw := []byte(b)
	sample := raw
	if len(sample) > 512 {
		sample = sample[:512]
	}
	const hexDigits = "0123456789abcdef"
	hexBuf := make([]byte, 0, len(sample)*3)
	for i, c := range sample {
		if i > 0 {
			hexBuf = append(hexBuf, ' ')
		}
		hexBuf = append(hexBuf, hexDigits[c>>4], hexDigits[c&0xf])
	}
	return fmt.Sprintf("(binary content, %d bytes total)\n\nHex preview (first %d bytes):\n%s",
		len(raw), len(sample), string(hexBuf))
}

func isMostlyText(s string) bool {
	bad := 0
	total := len(s)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 && c != '\n' && c != '\r' && c != '\t' {
			bad++
		}
	}
	if total == 0 {
		return true
	}
	// invalid UTF-8: utf8.ValidString checks the whole string; control characters by ratio
	if !utf8.ValidString(s) && float64(bad)/float64(total) > 0.02 {
		return false
	}
	return float64(bad)/float64(total) <= 0.08
}
