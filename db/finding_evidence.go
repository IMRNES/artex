package db

// FindingEvidence is one piece of finding evidence (the finding_evidence table).
// kind: command (command + output) / file (a working-directory file) / screenshot.
type FindingEvidence struct {
	Kind    string `json:"kind"`
	Command string `json:"command,omitempty"`
	Output  string `json:"output,omitempty"`
	Path    string `json:"path,omitempty"`
	Note    string `json:"note,omitempty"`
}

// FindingReview is the LLM reviewer's verdict (findings.review JSONB).
// State: queued/running/done/failed. Dubious records are capped at medium severity.
type FindingReview struct {
	State        string            `json:"state"`
	Metrics      map[string]string `json:"metrics,omitempty"`
	Capabilities map[string]string `json:"capabilities,omitempty"`
	Dubious      bool              `json:"dubious"`
	Reason       string            `json:"reason,omitempty"`
	Cvss         float64           `json:"cvss,omitempty"`
	Vector       string            `json:"vector,omitempty"`
	At           string            `json:"at,omitempty"`
}
