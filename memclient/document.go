// Package memclient is ARTEX's write-only-plus-recall client for a Hindsight
// bank configured with retain_extraction_mode "chunks": no LLM extraction, no
// observations, no consolidation. ARTEX writes the facts itself (from the
// exploration graph, which is already deterministic) and Hindsight only stores,
// embeds, resolves entities and builds links.
//
// See docs/hindsight-memory-plan.md for the measurements behind every rule
// encoded here:
//
//   - The unit of recall is a FACT, not a chunk. A document with chunks and an
//     empty facts array is imported and then never returned (§4.4).
//   - Facts must be full sentences; a keyword dump scores ~0 on the reranker
//     (§5.4).
//   - One document per object, update_mode replace. Append re-embeds the whole
//     document and its cost grows quadratically (§6.1) and can corrupt the
//     JSON (§6.2).
//   - Metadata values must be strings; a bool is a 400 (§4.6).
//   - Items are pre-split below the bank's chunk size, because the chunker cuts
//     mid-sentence (§6.4).
package memclient

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"
)

// Fact types accepted by the transfer importer. "observation" is only produced
// by consolidation, which a chunks bank never runs, so it is never written.
const (
	FactWorld      = "world"      // a claim about the target: finding, asset fact, version, config
	FactExperience = "experience" // what the agent did or saw: action, intent, hint, blocked branch
)

// FactMaxChars is the pre-split ceiling per item, in ESCAPED characters. The
// bank's retain_chunk_size is 2600; staying under it means our split wins and
// the chunker never cuts a sentence in half.
const FactMaxChars = 2600

// CausalRelation links one fact to another fact of the same document by index.
type CausalRelation struct {
	RelationType    string `json:"relation_type"`
	TargetFactIndex int    `json:"target_fact_index"`
}

// Chunk is one pre-split piece of original_text.
type Chunk struct {
	ChunkIndex int    `json:"chunk_index"`
	ChunkText  string `json:"chunk_text"`
}

// Fact is one recallable memory unit. Every field the importer validates is
// typed here so an invalid payload cannot be built by accident: Metadata is
// map[string]string because TransferFact.metadata rejects booleans.
type Fact struct {
	Text              string            `json:"text"`
	FactType          string            `json:"fact_type"`
	ChunkIndex        int               `json:"chunk_index"`
	Context           string            `json:"context,omitempty"`
	MentionedAt       string            `json:"mentioned_at,omitempty"`
	OccurredStart     string            `json:"occurred_start,omitempty"`
	OccurredEnd       string            `json:"occurred_end,omitempty"`
	Entities          []string          `json:"entities,omitempty"`
	Metadata          map[string]string `json:"metadata,omitempty"`
	Tags              []string          `json:"tags,omitempty"`
	ObservationScopes [][]string        `json:"observation_scopes,omitempty"`
	CausalRelations   []CausalRelation  `json:"causal_relations"`
}

// RetainParams is the per-document retain configuration.
type RetainParams struct {
	Context           string            `json:"context"`
	Metadata          map[string]string `json:"metadata,omitempty"`
	Entities          []Entity          `json:"entities,omitempty"`
	EventDate         string            `json:"event_date,omitempty"`
	ResolveEntities   bool              `json:"resolve_entities"`
	ObservationScopes [][]string        `json:"observation_scopes,omitempty"`
}

// Entity is one entity mention on a document.
type Entity struct {
	Text string `json:"text"`
	Type string `json:"type"`
}

// Document is one imported document: original text, its pre-split chunks, and
// the facts that become memory units.
type Document struct {
	ID           string       `json:"id"`
	OriginalText string       `json:"original_text"`
	RetainParams RetainParams `json:"retain_params"`
	Tags         []string     `json:"tags"`
	Chunks       []Chunk      `json:"chunks"`
	Facts        []Fact       `json:"facts"`
}

// Manifest is the transfer archive header. Only these four fields are required;
// every other TransferManifest field has a default.
type Manifest struct {
	SchemaVersion int    `json:"schema_version"`
	SourceBankID  string `json:"source_bank_id"`
	ArchiveType   string `json:"archive_type"`
	DocumentCount int    `json:"document_count"`
}

// BuildDocument assembles a document from one fact per record: it chunks the
// original text, assigns each fact the chunk it came from, and validates.
//
// The importer types both `tags` and `facts[].tags` as a required array: a nil
// slice marshals to null and the whole archive is rejected with
// "Input should be a valid array". A document built here therefore always
// carries at least the app tag, so a caller cannot ship a payload the server
// refuses for a reason that has nothing to do with its content.
func BuildDocument(id, originalText, context string, facts []Fact) (Document, error) {
	chunks := SplitChunks(originalText, FactMaxChars)
	tags := []string{"app:artex"}
	d := Document{
		ID:           id,
		OriginalText: originalText,
		RetainParams: RetainParams{Context: context, ResolveEntities: true, ObservationScopes: [][]string{{"app:artex"}}},
		Tags:         tags,
		Chunks:       chunks,
		Facts:        facts,
	}
	for i := range d.Facts {
		if d.Facts[i].ChunkIndex < 0 || d.Facts[i].ChunkIndex >= len(chunks) {
			d.Facts[i].ChunkIndex = 0
		}
		if d.Facts[i].Tags == nil {
			d.Facts[i].Tags = tags
		}
		if d.Facts[i].ObservationScopes == nil {
			d.Facts[i].ObservationScopes = [][]string{{"app:artex"}}
		}
		if d.Facts[i].CausalRelations == nil {
			d.Facts[i].CausalRelations = []CausalRelation{}
		}
	}
	return d, d.Validate()
}

// Validate reports every reason the importer would reject or silently drop this
// document. The empty-facts case is the one that matters most: the import
// succeeds, the document is listed, and recall never returns it (§4.4).
func (d Document) Validate() error {
	if strings.TrimSpace(d.ID) == "" {
		return fmt.Errorf("document id is required")
	}
	if len(d.Tags) == 0 {
		return fmt.Errorf("document %s has no tags: the importer types tags as a required array and rejects a null", d.ID)
	}
	if len(d.Facts) == 0 {
		return fmt.Errorf("document %s has no facts: the import would succeed and recall would never return it", d.ID)
	}
	if len(d.Chunks) == 0 {
		return fmt.Errorf("document %s has no chunks", d.ID)
	}
	for i, f := range d.Facts {
		if strings.TrimSpace(f.Text) == "" {
			return fmt.Errorf("document %s fact %d has empty text", d.ID, i)
		}
		switch f.FactType {
		case FactWorld, FactExperience:
		case "":
			return fmt.Errorf("document %s fact %d has no fact_type", d.ID, i)
		default:
			return fmt.Errorf("document %s fact %d has fact_type %q: only world and experience are written (observation is consolidation-only)", d.ID, i, f.FactType)
		}
		if f.ChunkIndex < 0 || f.ChunkIndex >= len(d.Chunks) {
			return fmt.Errorf("document %s fact %d points at chunk %d of %d", d.ID, i, f.ChunkIndex, len(d.Chunks))
		}
		for _, c := range f.CausalRelations {
			if c.TargetFactIndex < 0 || c.TargetFactIndex >= len(d.Facts) {
				return fmt.Errorf("document %s fact %d has a causal relation to fact %d of %d", d.ID, i, c.TargetFactIndex, len(d.Facts))
			}
		}
	}
	return nil
}

// SplitChunks cuts text into chunks under limit ESCAPED characters, preferring
// a newline and then a space boundary so a sentence is not cut mid-word. It
// measures the JSON-escaped length because that is what the chunker sees.
func SplitChunks(text string, limit int) []Chunk {
	if limit <= 0 {
		limit = FactMaxChars
	}
	if text == "" {
		return []Chunk{{ChunkIndex: 0, ChunkText: ""}}
	}
	var chunks []Chunk
	rest := text
	for len(rest) > 0 {
		cut := chunkCut(rest, limit)
		chunks = append(chunks, Chunk{ChunkIndex: len(chunks), ChunkText: rest[:cut]})
		rest = rest[cut:]
	}
	return chunks
}

// chunkCut returns the byte length of the next chunk of s: the longest prefix
// whose escaped length fits limit, trimmed back to a boundary when one exists
// in the last third of that prefix.
func chunkCut(s string, limit int) int {
	escaped := 0
	end := 0
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			size = 1
		}
		cost := escapedLen(r)
		if escaped+cost > limit {
			break
		}
		escaped += cost
		i += size
		end = i
	}
	if end == 0 {
		// A single rune costs more than the limit (limit is tiny): take one rune
		// so the loop always advances.
		_, size := utf8.DecodeRuneInString(s)
		if size <= 0 {
			size = 1
		}
		return size
	}
	if end >= len(s) {
		return end
	}
	// Prefer a boundary in the last third of the chunk.
	floor := end - max(end/3, 1)
	for i := end - 1; i >= floor; i-- {
		if s[i] == '\n' || s[i] == ' ' {
			if i+1 > floor {
				return i + 1
			}
		}
	}
	return end
}

// escapedLen is the length r contributes to a JSON string body.
func escapedLen(r rune) int {
	switch r {
	case '"', '\\':
		return 2
	case '\n', '\r', '\t':
		return 2
	case '\b', '\f':
		return 2
	}
	if r < 0x20 {
		return 6 // \u00XX
	}
	if r > 0xFFFF {
		return 12 // a surrogate pair
	}
	if r > 0x7F {
		return utf8.RuneLen(r)
	}
	return 1
}

// EscapedLen is the JSON-escaped length of s, the number the chunker measures.
func EscapedLen(s string) int {
	n := 0
	for _, r := range s {
		n += escapedLen(r)
	}
	return n
}

// OperationID derives a deterministic operation identifier from a document id
// and a watermark, so a retry of the same import is recognisable in logs. The
// transfer endpoint does not accept an operation id (it always allocates one);
// idempotency comes from document_conflict=replace plus a stable document id.
func OperationID(documentID, watermark string) string {
	sum := sha256.Sum256([]byte(documentID + ":" + watermark))
	h := hex.EncodeToString(sum[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// SortedTags returns tags deduped and sorted, so two builds of the same scope
// produce byte-identical documents.
func SortedTags(tags []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(tags))
	for _, t := range tags {
		t = strings.TrimSpace(t)
		if t == "" || seen[t] {
			continue
		}
		seen[t] = true
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

// MarshalDocument is the exact JSON written into the archive; kept in one place
// so tests can compare bytes. It normalises the two slices the importer types as
// a required array: a nil CausalRelations marshals to null and the importer
// rejects the whole document with "Input should be a valid array", so a document
// built by hand (not via BuildDocument) must not be able to ship null here.
func MarshalDocument(d Document) ([]byte, error) {
	for i := range d.Facts {
		if d.Facts[i].CausalRelations == nil {
			d.Facts[i].CausalRelations = []CausalRelation{}
		}
	}
	return json.Marshal(d)
}
