package server

// finding_evidence.go — the findings evidence child table (kind: command/file/screenshot).
// The table definition is in db/schema.sql under finding_evidence; rows cascade-delete with findings.

import (
	"github.com/Autumn-27/artex/db"
)

// FindingEvidence is one piece of finding evidence.
type FindingEvidence = db.FindingEvidence

// ListFindingEvidence returns all evidence for one finding (ascending by seq).
func (s *Server) ListFindingEvidence(findingID int64) ([]db.FindingEvidence, error) {
	rows, err := s.m.pg.Query(
		`SELECT kind, command, output, path, note FROM finding_evidence WHERE finding_id=$1 ORDER BY seq`,
		findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []db.FindingEvidence
	for rows.Next() {
		var e db.FindingEvidence
		if err := rows.Scan(&e.Kind, &e.Command, &e.Output, &e.Path, &e.Note); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, nil
}

// AppendFindingEvidence appends one piece of evidence (seq increments automatically).
func (s *Server) AppendFindingEvidence(findingID int64, e db.FindingEvidence) error {
	_, err := s.m.pg.Exec(
		`INSERT INTO finding_evidence (finding_id, seq, kind, command, output, path, note)
SELECT $1, COALESCE(MAX(seq)+1, 0), $2, $3, $4, $5, $6 FROM finding_evidence WHERE finding_id=$1`,
		findingID, e.Kind, e.Command, e.Output, e.Path, e.Note)
	return err
}
