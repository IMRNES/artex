package server

import (
	"database/sql"
	"net/http"
	"time"
)

// Approval-statistics aggregation (guard audit): intercept rate, distribution by
// status/source/tool, and the model's mean decision latency.
// Source = intercept_pending (historical and in-flight approvals share the table); latency =
// decided_at - created_at.

// InterceptStats is the aggregate view at the top of the approval-records page.
type InterceptStats struct {
	Total          int            `json:"total"`
	Allowed        int            `json:"allowed"`
	Denied         int            `json:"denied"`
	Pending        int            `json:"pending"`
	Timeout        int            `json:"timeout"`
	DenyRate       float64        `json:"deny_rate"` // denied/(allowed+denied+timeout)
	BySource       map[string]int `json:"by_source"` // rule / model / unknown
	ByTool         map[string]int `json:"by_tool"`   // top 10 tools by decisions
	ModelDecisions int            `json:"model_decisions"`
	ModelAvgMs     int64          `json:"model_avg_ms"`
	WindowHours    int            `json:"window_hours"`
	CallTotal      int64          `json:"call_total"`     // every tool call in the window (the true denominator)
	TrueDenyRate   float64        `json:"true_deny_rate"` // denied/call_total: the true intercept rate
}

func (s *Server) interceptStats(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	window := parseWindowHours(r.URL.Query().Get("hours"))
	// window=0 means "everything": no time filter. Previously since=now made WHERE created_at>=now
	// always empty — with no hours passed, the stat cards showed all zeros while the table had rows
	// (a pitfall hit in practice).
	var rows *sql.Rows
	var err error
	if window > 0 {
		since := time.Now().Add(-time.Duration(window) * time.Hour)
		rows, err = pg.Query(`
			SELECT status,
			       COALESCE(NULLIF(decision_source,''),
			        CASE WHEN rule_id IS NOT NULL THEN 'rule'
			             WHEN reason LIKE '[模型]%' THEN 'model' ELSE 'unknown' END) AS src,
			       tool_name,
			       CASE WHEN decided_at IS NOT NULL
			            THEN EXTRACT(EPOCH FROM (decided_at - created_at)) * 1000 END AS ms
			FROM intercept_pending
			WHERE created_at >= $1`, since)
	} else {
		rows, err = pg.Query(`
			SELECT status,
			       COALESCE(NULLIF(decision_source,''),
			        CASE WHEN rule_id IS NOT NULL THEN 'rule'
			             WHEN reason LIKE '[模型]%' THEN 'model' ELSE 'unknown' END) AS src,
			       tool_name,
			       CASE WHEN decided_at IS NOT NULL
			            THEN EXTRACT(EPOCH FROM (decided_at - created_at)) * 1000 END AS ms
			FROM intercept_pending`)
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()

	st := InterceptStats{
		WindowHours: window,
		BySource:    map[string]int{},
		ByTool:      map[string]int{},
	}
	var modelMsSum, modelMsN int64
	for rows.Next() {
		var status, src, tool string
		var ms *float64
		if err := rows.Scan(&status, &src, &tool, &ms); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		st.Total++
		switch status {
		case "allowed":
			st.Allowed++
		case "denied":
			st.Denied++
		case "pending":
			st.Pending++
		case "timeout":
			st.Timeout++
		}
		st.BySource[src]++
		if len(st.ByTool) < 10 || st.ByTool[tool] > 0 {
			st.ByTool[tool]++
		}
		if src == "model" {
			st.ModelDecisions++
			if ms != nil {
				modelMsSum += int64(*ms)
				modelMsN++
			}
		}
	}
	if err := rows.Err(); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	decided := st.Allowed + st.Denied + st.Timeout
	if decided > 0 {
		st.DenyRate = float64(st.Denied) / float64(decided)
	}
	if modelMsN > 0 {
		st.ModelAvgMs = modelMsSum / modelMsN
	}
	// The true intercept-rate denominator is denied / every tool call in the window (activity
	// kind='tool_use'). DenyRate is only "the share of denials among recorded decisions" — calls
	// allowed before the judge was enabled and unmatched by any rule never enter
	// intercept_pending, so historical allowed rows are badly undersampled and DenyRate runs high
	// (it once read 77% against a true figure below 1%). CallTotal/TrueDenyRate are the operational
	// figures.
	if calls := s.statsWindowToolCalls(window); calls > 0 {
		st.CallTotal = calls
		st.TrueDenyRate = float64(st.Denied) / float64(calls)
	}
	writeJSON(w, 200, map[string]any{"stats": st})
}

// statsWindowToolCalls counts every tool call in the window (activity table tool_use events,
// across all agents: planner/worker/main). window=0 means all time.
func (s *Server) statsWindowToolCalls(window int) int64 {
	pg := s.m.PG()
	if pg == nil {
		return 0
	}
	q := `SELECT COUNT(*) FROM activity WHERE kind='tool_use'`
	var args []any
	if window > 0 {
		q += ` AND created_at >= $1`
		args = append(args, time.Now().Add(-time.Duration(window)*time.Hour))
	}
	var n int64
	if err := pg.QueryRow(q, args...).Scan(&n); err != nil {
		return 0
	}
	return n
}

func parseWindowHours(raw string) int {
	switch raw {
	case "24":
		return 24
	case "168":
		return 168
	case "720":
		return 720
	}
	return 0 // everything
}
