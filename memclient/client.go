package memclient

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// Client talks to one Hindsight bank. It is safe for concurrent use.
//
// The transport mirrors notify/http.go: an explicit timeout and a bounded
// response read. There is no dial guard here because the bank lives on the
// operator's own network (a tailnet address in the reference deployment) and
// the address is configured, not model-supplied.
type Client struct {
	BaseURL  string
	BankID   string
	APIToken string // optional bearer, for an instance with auth enabled
	HTTP     *http.Client
}

// Env names read by FromEnv.
const (
	EnvURL    = "ARTEX_HINDSIGHT_URL"
	EnvBank   = "ARTEX_HINDSIGHT_BANK"
	EnvToken  = "ARTEX_HINDSIGHT_TOKEN"
	EnvRecall = "ARTEX_HINDSIGHT_RECALL"
	EnvWrite  = "ARTEX_HINDSIGHT_WRITE"
	EnvOff    = "ARTEX_HINDSIGHT_OFF"
)

// DefaultBank is the bank ARTEX writes to.
const DefaultBank = "artex"

// maxResponseBytes bounds a JSON response; recall with chunks included is the
// largest one and stays well under it.
const maxResponseBytes = 8 << 20

// New returns a client for baseURL and bankID with a 30s timeout.
func New(baseURL, bankID, token string) *Client {
	return &Client{
		BaseURL:  strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		BankID:   bankID,
		APIToken: token,
		HTTP:     &http.Client{Timeout: 30 * time.Second},
	}
}

// FromEnv builds a client from the environment, or nil when ARTEX_HINDSIGHT_URL
// is unset: no URL means the feature is simply off, which is the default.
func FromEnv() *Client {
	base := strings.TrimSpace(os.Getenv(EnvURL))
	if base == "" {
		return nil
	}
	bank := strings.TrimSpace(os.Getenv(EnvBank))
	if bank == "" {
		bank = DefaultBank
	}
	return New(base, bank, os.Getenv(EnvToken))
}

// WriteEnabled reports whether the writer stage is on. Default off: a bank
// address alone does not start sending task data to it.
func WriteEnabled() bool { return flagOn(EnvWrite, false) }

// RecallEnabled reports whether the reader stage is on. Default off.
func RecallEnabled() bool { return flagOn(EnvRecall, false) }

// Disabled reports the master kill switch, ARTEX_HINDSIGHT_OFF. When set, both
// stages stop without any other change — the documented rollback (§10).
func Disabled() bool { return flagOn(EnvOff, false) }

func flagOn(name string, def bool) bool {
	v := strings.TrimSpace(os.Getenv(name))
	if v == "" {
		return def
	}
	switch strings.ToLower(v) {
	case "1", "true", "on", "yes":
		return true
	case "0", "false", "off", "no":
		return false
	}
	return def
}

// bankPath builds /v1/default/banks/<bank><suffix>. The bank id and document ids
// are NOT path-escaped: the server matches a document id literally, so an
// escaped colon ("%3A") resolves to nothing (§6.6).
func (c *Client) bankPath(suffix string) string {
	return c.BaseURL + "/v1/default/banks/" + c.BankID + suffix
}

func (c *Client) do(ctx context.Context, method, rawURL string, body io.Reader, contentType string) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, method, rawURL, body)
	if err != nil {
		return nil, 0, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	req.Header.Set("Accept", "application/json")
	if c.APIToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.APIToken)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	if resp.StatusCode >= 400 {
		return raw, resp.StatusCode, fmt.Errorf("%s %s: HTTP %d: %s", method, redactURL(rawURL), resp.StatusCode, snippet(raw))
	}
	return raw, resp.StatusCode, nil
}

// redactURL drops the query and userinfo from a URL for an error message.
func redactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "hindsight"
	}
	return u.Scheme + "://" + u.Host + u.Path
}

func snippet(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 300 {
		s = s[:300] + "…"
	}
	return s
}

// ---- bank configuration ----

// BankConfig is the subset of the bank configuration ARTEX sets and verifies.
// A chunks bank must have extraction off, observations off and consolidation
// off: anything else starts an LLM path that this design explicitly excludes.
type BankConfig struct {
	RetainExtractionMode    string `json:"retain_extraction_mode"`
	EnableObservations      bool   `json:"enable_observations"`
	EnableAutoConsolidation bool   `json:"enable_auto_consolidation"`
	EnableGraphRetrieval    bool   `json:"enable_graph_retrieval"`
	EnableTemporalRetrieval bool   `json:"enable_temporal_retrieval"`
	EnableReranking         bool   `json:"enable_reranking"`
	EnableTextSearch        bool   `json:"enable_text_search"`
	RetainChunkSize         int    `json:"retain_chunk_size"`
}

// DesiredBankConfig is the recipe from §3.1 of the plan.
func DesiredBankConfig() BankConfig {
	return BankConfig{
		RetainExtractionMode:    "chunks",
		EnableObservations:      false,
		EnableAutoConsolidation: false,
		EnableGraphRetrieval:    false,
		EnableTemporalRetrieval: false,
		EnableReranking:         true,
		EnableTextSearch:        true,
		RetainChunkSize:         FactMaxChars,
	}
}

// memoryDefense is the bank's own redaction rule, kept as a second net behind
// memclient.Redact (§6.3).
var memoryDefense = map[string]any{
	"enabled": true,
	"rules":   []map[string]string{{"on": "sensitive_data", "action": "redact"}},
}

// EnsureBank creates the bank if needed and applies the desired configuration.
//
// Two calls, because the endpoints do different things and mixing them up is
// silent: PUT /banks/<id> takes a FLAT object and only sets the bank's identity
// (name, mission, disposition) — config fields in that body are accepted with
// 200 and then ignored. PATCH /banks/<id>/config is the one that changes
// settings and it wants {"updates": {...}}; a flat body there is a 422. The
// plan's §3.1/§3.2 note the same asymmetry.
func (c *Client) EnsureBank(ctx context.Context) error {
	// Create-or-update the bank itself. An existing bank keeps its identity, so
	// this is safe to repeat.
	if _, _, err := c.do(ctx, http.MethodPut, c.bankPath(""), bytes.NewReader([]byte("{}")), "application/json"); err != nil {
		return fmt.Errorf("create bank %s: %w", c.BankID, err)
	}
	// Apply the recipe.
	desired := DesiredBankConfig()
	flat, err := json.Marshal(desired)
	if err != nil {
		return err
	}
	updates := map[string]any{}
	if err := json.Unmarshal(flat, &updates); err != nil {
		return err
	}
	updates["memory_defense"] = memoryDefense
	body, err := json.Marshal(map[string]any{"updates": updates})
	if err != nil {
		return err
	}
	if _, _, err := c.do(ctx, http.MethodPatch, c.bankPath("/config"), bytes.NewReader(body), "application/json"); err != nil {
		return fmt.Errorf("configure bank %s: %w", c.BankID, err)
	}
	return nil
}

// Config reads the bank configuration.
func (c *Client) Config(ctx context.Context) (BankConfig, error) {
	var out struct {
		Config BankConfig `json:"config"`
	}
	raw, _, err := c.do(ctx, http.MethodGet, c.bankPath("/config"), nil, "")
	if err != nil {
		return BankConfig{}, err
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return BankConfig{}, fmt.Errorf("decode bank config: %w", err)
	}
	return out.Config, nil
}

// VerifyConfig checks that a chunks bank really has no LLM path left. It is the
// phase-0 gate's first criterion: an extraction mode other than "chunks" (or an
// enabled observation/consolidation pass) means the bank would call a
// generative model.
func VerifyConfig(cfg BankConfig) error {
	var bad []string
	if cfg.RetainExtractionMode != "chunks" {
		bad = append(bad, fmt.Sprintf("retain_extraction_mode=%q (want chunks)", cfg.RetainExtractionMode))
	}
	if cfg.EnableObservations {
		bad = append(bad, "enable_observations=true (consolidation calls an LLM)")
	}
	if cfg.EnableAutoConsolidation {
		bad = append(bad, "enable_auto_consolidation=true")
	}
	if !cfg.EnableReranking {
		bad = append(bad, "enable_reranking=false (no abstention)")
	}
	if len(bad) > 0 {
		return errors.New("bank is not a zero-LLM bank: " + strings.Join(bad, "; "))
	}
	return nil
}

// ---- import ----

// ImportResult is the completed operation's result metadata.
type ImportResult struct {
	OperationID          string         `json:"operation_id"`
	Status               string         `json:"status"`
	Error                string         `json:"error_message"`
	FactsImported        int            `json:"facts_imported"`
	DocumentsImported    int            `json:"documents_imported"`
	DocumentsSkipped     int            `json:"documents_skipped"`
	SkippedDocumentIDs   []string       `json:"skipped_document_ids"`
	ObservationsImported int            `json:"observations_imported"`
	Extra                map[string]any `json:"-"`
}

// BuildArchive writes a transfer ZIP: manifest.json + documents/NNNNNN.json.
// Documents are written in the order given; their IDs, not their positions,
// decide identity on import.
func BuildArchive(docs []Document) ([]byte, error) {
	if len(docs) == 0 {
		return nil, errors.New("no documents to import")
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	man := Manifest{SchemaVersion: 1, SourceBankID: "artex-extractor", ArchiveType: "documents", DocumentCount: len(docs)}
	mb, err := json.Marshal(man)
	if err != nil {
		return nil, err
	}
	w, err := zw.Create("manifest.json")
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(mb); err != nil {
		return nil, err
	}
	for i, d := range docs {
		raw, err := MarshalDocument(d)
		if err != nil {
			return nil, fmt.Errorf("document %s: %w", d.ID, err)
		}
		w, err := zw.Create(fmt.Sprintf("documents/%06d.json", i))
		if err != nil {
			return nil, err
		}
		if _, err := w.Write(raw); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Import uploads docs as one archive with mode=merge and document_conflict=
// replace: replacing is idempotent (re-importing the same 200 documents leaves
// the node and document counts unchanged, §4.7) and never grows a document.
// It polls the operation to a terminal state.
func (c *Client) Import(ctx context.Context, docs []Document) (ImportResult, error) {
	archive, err := BuildArchive(docs)
	if err != nil {
		return ImportResult{}, err
	}
	return c.ImportArchive(ctx, archive)
}

// ImportArchive uploads an already-built archive.
func (c *Client) ImportArchive(ctx context.Context, archive []byte) (ImportResult, error) {
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	fw, err := mw.CreateFormFile("file", "artex-import.zip")
	if err != nil {
		return ImportResult{}, err
	}
	if _, err := fw.Write(archive); err != nil {
		return ImportResult{}, err
	}
	if err := mw.Close(); err != nil {
		return ImportResult{}, err
	}
	endpoint := c.bankPath("/transfer/import") + "?mode=merge&document_conflict=replace"
	raw, _, err := c.do(ctx, http.MethodPost, endpoint, &body, mw.FormDataContentType())
	if err != nil {
		return ImportResult{}, err
	}
	var accepted struct {
		OperationID string `json:"operation_id"`
		Status      string `json:"status"`
	}
	if err := json.Unmarshal(raw, &accepted); err != nil {
		return ImportResult{}, fmt.Errorf("decode import response: %w", err)
	}
	if accepted.OperationID == "" {
		return ImportResult{}, errors.New("import accepted without an operation id")
	}
	return c.waitOperation(ctx, accepted.OperationID)
}

// Operation is one bank operation.
type Operation struct {
	OperationID    string          `json:"operation_id"`
	Status         string          `json:"status"`
	OperationType  string          `json:"operation_type"`
	ErrorMessage   *string         `json:"error_message"`
	ResultMetadata json.RawMessage `json:"result_metadata"`
}

// Operation fetches one operation.
func (c *Client) Operation(ctx context.Context, id string) (Operation, error) {
	raw, _, err := c.do(ctx, http.MethodGet, c.bankPath("/operations/"+id), nil, "")
	if err != nil {
		return Operation{}, err
	}
	var op Operation
	if err := json.Unmarshal(raw, &op); err != nil {
		return Operation{}, err
	}
	return op, nil
}

// waitOperation polls until the operation is completed or failed, or ctx ends.
func (c *Client) waitOperation(ctx context.Context, id string) (ImportResult, error) {
	deadline := time.Now().Add(5 * time.Minute)
	for {
		op, err := c.Operation(ctx, id)
		if err == nil {
			switch op.Status {
			case "completed":
				var meta struct {
					FactsImported        int      `json:"facts_imported"`
					DocumentsImported    int      `json:"documents_imported"`
					DocumentsSkipped     int      `json:"documents_skipped"`
					SkippedDocumentIDs   []string `json:"skipped_document_ids"`
					ObservationsImported int      `json:"observations_imported"`
				}
				_ = json.Unmarshal(op.ResultMetadata, &meta)
				return ImportResult{
					OperationID:          id,
					Status:               op.Status,
					FactsImported:        meta.FactsImported,
					DocumentsImported:    meta.DocumentsImported,
					DocumentsSkipped:     meta.DocumentsSkipped,
					SkippedDocumentIDs:   meta.SkippedDocumentIDs,
					ObservationsImported: meta.ObservationsImported,
				}, nil
			case "failed":
				msg := "operation failed"
				if op.ErrorMessage != nil && *op.ErrorMessage != "" {
					msg = *op.ErrorMessage
				}
				return ImportResult{OperationID: id, Status: op.Status, Error: msg}, errors.New(msg)
			}
		}
		if time.Now().After(deadline) {
			return ImportResult{OperationID: id, Status: "timeout"}, fmt.Errorf("import operation %s did not finish in 5m", id)
		}
		select {
		case <-ctx.Done():
			return ImportResult{OperationID: id}, ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// ---- recall ----

// RecallRequest is the subset of the recall body ARTEX uses. Every field is set
// explicitly by the caller-built request so the response shape does not depend
// on bank defaults.
type RecallRequest struct {
	Query     string             `json:"query"`
	Types     []string           `json:"types,omitempty"`
	Budget    string             `json:"budget,omitempty"`
	MaxTokens int                `json:"max_tokens,omitempty"`
	Tags      []string           `json:"tags,omitempty"`
	TagsMatch string             `json:"tags_match,omitempty"`
	MinScores map[string]float64 `json:"min_scores,omitempty"`
	Include   *IncludeOptions    `json:"include,omitempty"`
}

// IncludeOptions asks for the surrounding chunk text of each hit.
type IncludeOptions struct {
	Chunks *ChunkIncludeOptions `json:"chunks,omitempty"`
}

// ChunkIncludeOptions bounds the chunk text returned with a hit.
type ChunkIncludeOptions struct {
	MaxTokens int `json:"max_tokens"`
}

// RecallHit is one recalled memory unit.
type RecallHit struct {
	ID          string            `json:"id"`
	Text        string            `json:"text"`
	Type        string            `json:"type"`
	Context     string            `json:"context"`
	DocumentID  string            `json:"document_id"`
	ChunkID     string            `json:"chunk_id"`
	MentionedAt string            `json:"mentioned_at"`
	Metadata    map[string]string `json:"metadata"`
	Tags        []string          `json:"tags"`
	Scores      struct {
		Final    float64 `json:"final"`
		Reranker float64 `json:"reranker"`
		Semantic float64 `json:"semantic"`
		Keyword  float64 `json:"keyword"`
	} `json:"scores"`
}

// RecallResponse is the recall result.
type RecallResponse struct {
	Results []RecallHit `json:"results"`
}

// Recall runs one recall. An empty Results is a valid answer (the reranker
// floor makes the bank abstain rather than return noise, §5.3) — callers must
// not retry with a lower floor.
func (c *Client) Recall(ctx context.Context, req RecallRequest) (RecallResponse, error) {
	if strings.TrimSpace(req.Query) == "" {
		return RecallResponse{}, errors.New("recall query is required")
	}
	buf, err := json.Marshal(req)
	if err != nil {
		return RecallResponse{}, err
	}
	raw, _, err := c.do(ctx, http.MethodPost, c.bankPath("/memories/recall"), bytes.NewReader(buf), "application/json")
	if err != nil {
		return RecallResponse{}, err
	}
	var out RecallResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return RecallResponse{}, fmt.Errorf("decode recall response: %w", err)
	}
	return out, nil
}

// ---- housekeeping ----

// DeleteDocument removes one document. Only call it after the operation that
// wrote it completed: deleting an in-flight async write reports "Document not
// found" and the document then appears anyway (§6.5).
func (c *Client) DeleteDocument(ctx context.Context, id string) error {
	_, _, err := c.do(ctx, http.MethodDelete, c.bankPath("/documents/"+id), nil, "")
	return err
}

// DocumentSummary is one row of the document list. MemoryUnitCount is the
// phase-0 gate's "facts landed" check: a document imported with N facts must
// report memory_unit_count N, and a document with 0 is invisible to recall
// (§4.4) even though the import succeeded.
type DocumentSummary struct {
	ID              string   `json:"id"`
	TextLength      int      `json:"text_length"`
	OriginalText    string   `json:"original_text"` // only the single-document endpoint returns it
	MemoryUnitCount int      `json:"memory_unit_count"`
	Tags            []string `json:"tags"`
	CreatedAt       string   `json:"created_at"`
	UpdatedAt       string   `json:"updated_at"`
	ContentHash     string   `json:"content_hash"`
}

// Chars reports the stored text length: the list endpoint returns text_length,
// the detail endpoint returns original_text instead, so neither alone is
// reliable.
func (d DocumentSummary) Chars() int {
	if d.TextLength > 0 {
		return d.TextLength
	}
	return len(d.OriginalText)
}

// Documents lists documents. limit <= 0 asks for 100.
func (c *Client) Documents(ctx context.Context, limit int) ([]DocumentSummary, error) {
	page, err := c.DocumentsPage(ctx, limit, 0)
	return page.Items, err
}

// DocumentPage is one page of the document list plus the bank's total, which is
// what a prune needs: without the total it cannot tell "the bank holds 40
// documents" from "the bank holds 40 000 and this is page one".
type DocumentPage struct {
	Items []DocumentSummary `json:"items"`
	Total int               `json:"total"`
}

// DocumentsPage lists one page of documents. limit <= 0 asks for 100; offset
// pages through the bank oldest-first is NOT guaranteed, so a caller that
// deletes while paging must re-list rather than advance the offset past rows it
// just removed.
func (c *Client) DocumentsPage(ctx context.Context, limit, offset int) (DocumentPage, error) {
	if limit <= 0 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}
	raw, _, err := c.do(ctx, http.MethodGet, c.bankPath(fmt.Sprintf("/documents?limit=%d&offset=%d", limit, offset)), nil, "")
	if err != nil {
		return DocumentPage{}, err
	}
	var out DocumentPage
	if err := json.Unmarshal(raw, &out); err != nil {
		return DocumentPage{}, fmt.Errorf("decode document list: %w", err)
	}
	return out, nil
}

// Document fetches one document summary by id.
func (c *Client) Document(ctx context.Context, id string) (DocumentSummary, error) {
	raw, _, err := c.do(ctx, http.MethodGet, c.bankPath("/documents/"+id), nil, "")
	if err != nil {
		return DocumentSummary{}, err
	}
	var out DocumentSummary
	if err := json.Unmarshal(raw, &out); err != nil {
		return DocumentSummary{}, fmt.Errorf("decode document %s: %w", id, err)
	}
	return out, nil
}

// Stats is the subset of bank statistics the phase-0 gate checks.
type Stats struct {
	TotalDocuments     int            `json:"total_documents"`
	TotalNodes         int            `json:"total_nodes"`
	TotalObservations  int            `json:"total_observations"`
	LastConsolidatedAt *string        `json:"last_consolidated_at"`
	LinksByLinkType    map[string]int `json:"links_by_link_type"`
	NodesByFactType    map[string]int `json:"nodes_by_fact_type"`
}

// Stats reads bank statistics. Note the counters are not a reliable view of what
// this bank holds — a bank with a listed document can still report
// total_documents: 0 — so they are only used for the signals they do report
// honestly: observations, consolidation and link types. Use Documents to see
// what is actually stored.
func (c *Client) Stats(ctx context.Context) (Stats, error) {
	raw, _, err := c.do(ctx, http.MethodGet, c.bankPath("/stats"), nil, "")
	if err != nil {
		return Stats{}, err
	}
	var out Stats
	if err := json.Unmarshal(raw, &out); err != nil {
		return Stats{}, err
	}
	return out, nil
}

// LLMRequest is one row of the model audit log.
type LLMRequest struct {
	Scope    string `json:"scope"`
	Provider string `json:"provider"`
	Model    string `json:"model"`
}

// LLMRequests reads the bank's model audit log.
func (c *Client) LLMRequests(ctx context.Context, limit int) ([]LLMRequest, error) {
	if limit <= 0 {
		limit = 200
	}
	raw, _, err := c.do(ctx, http.MethodGet, c.bankPath(fmt.Sprintf("/llm-requests?limit=%d", limit)), nil, "")
	if err != nil {
		return nil, err
	}
	var out struct {
		Requests []LLMRequest `json:"requests"`
		Items    []LLMRequest `json:"items"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	if len(out.Requests) > 0 {
		return out.Requests, nil
	}
	return out.Items, nil
}

// NonLLMScopes are the only model scopes a zero-LLM bank may log.
var NonLLMScopes = map[string]bool{"embedding_document": true, "embedding_query": true, "rerank": true}

// VerifyNoGenerativeCalls fails when the audit log shows any scope outside the
// three non-generative ones. This is the phase-0 gate's "zero LLM chat" check.
func VerifyNoGenerativeCalls(reqs []LLMRequest) error {
	var bad []string
	for _, r := range reqs {
		if !NonLLMScopes[r.Scope] {
			bad = append(bad, fmt.Sprintf("%s(%s/%s)", r.Scope, r.Provider, r.Model))
		}
	}
	if len(bad) > 0 {
		return fmt.Errorf("bank logged %d generative model calls: %s", len(bad), strings.Join(bad, ", "))
	}
	return nil
}
