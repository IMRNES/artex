package server

// finding_upgrade.go — the vulnerability-hub merge batch: the findings table becomes the single
// vulnerability centre. The ALTER batch at the end of the schema added the CVSS/review/raw-packet/
// reproduction/remediation/platform columns to findings. Evidence child-table methods live in
// finding_evidence.go.

import (
	"encoding/json"

	"github.com/Autumn-27/artex/db"
)

// FindingUpgrade is the upgrade field set for one finding.
type FindingUpgrade struct {
	Cvss        float64           `json:"cvss"`
	CvssVector  string            `json:"cvss_vector"`
	Packet      string            `json:"packet"`
	Repro       string            `json:"repro"`
	Remediation string            `json:"remediation"`
	Review      *db.FindingReview `json:"review,omitempty"`
}

// GetFindingUpgrade reads the upgrade fields.
func (s *Server) GetFindingUpgrade(findingID int64) (*FindingUpgrade, error) {
	var u FindingUpgrade
	var review []byte
	err := s.m.pg.QueryRow(
		`SELECT cvss, cvss_vector, COALESCE(packet,''), COALESCE(repro,''), COALESCE(remediation,''), COALESCE(review,'{}'::jsonb)
FROM findings WHERE id=$1`, findingID,
	).Scan(&u.Cvss, &u.CvssVector, &u.Packet, &u.Repro, &u.Remediation, &review)
	if err != nil {
		return nil, err
	}
	if len(review) > 0 && string(review) != "{}" {
		u.Review = &db.FindingReview{}
		_ = json.Unmarshal(review, u.Review)
	}
	return &u, nil
}

// SetFindingUpgrade writes the upgrade fields back (the reviewer passes score/vector already computed by the cvss package).
func (s *Server) SetFindingUpgrade(findingID int64, u FindingUpgrade) error {
	b, _ := json.Marshal(u.Review)
	_, err := s.m.pg.Exec(
		`UPDATE findings SET cvss=$2, cvss_vector=$3, packet=$4, repro=$5, remediation=$6, review=$7 WHERE id=$1`,
		findingID, u.Cvss, u.CvssVector, u.Packet, u.Repro, u.Remediation, string(b))
	return err
}

// QueueFindingReview marks a finding as awaiting review.
func (s *Server) QueueFindingReview(findingID int64) error {
	_, err := s.m.pg.Exec(
		`UPDATE findings SET review=jsonb_set(COALESCE(review,'{}'::jsonb), '{state}', '"queued"') WHERE id=$1`,
		findingID)
	return err
}

// PickQueuedFindingReviews returns the ids awaiting review: explicitly queued ones plus new
// findings never reviewed (review IS NULL or an empty object — a new submission is reviewed
// automatically; the failed terminal state is not retried).
func (s *Server) PickQueuedFindingReviews(limit int) ([]int64, error) {
	rows, err := s.m.pg.Query(
		`SELECT id FROM findings WHERE review->>'state'='queued' OR review IS NULL OR review='{}'::jsonb ORDER BY id LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, nil
}

// MarkFindingReviewRunning claims queued→running (prevents a concurrent double review).
func (s *Server) MarkFindingReviewRunning(id int64) bool {
	ct, err := s.m.pg.Exec(
		`UPDATE findings SET review='{"state":"running"}'::jsonb
WHERE id=$1 AND (review->>'state'='queued' OR review IS NULL OR review='{}'::jsonb)`, id)
	if err != nil {
		return false
	}
	n, _ := ct.RowsAffected()
	return n == 1
}

// FinishFindingReview writes the verdict back (severity/score passed in already computed by the cvss package).
func (s *Server) FinishFindingReview(id int64, rev db.FindingReview, severity string, score float64, vector string) error {
	b, _ := json.Marshal(rev)
	_, err := s.m.pg.Exec(
		`UPDATE findings SET severity=$2, cvss=$3, cvss_vector=$4, review=jsonb_set($5::jsonb, '{retries}', '0') WHERE id=$1`,
		id, severity, score, vector, string(b))
	return err
}
