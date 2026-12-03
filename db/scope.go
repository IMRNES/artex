package db

// scope.go — the task's authorization scope as structured facts for the AI judge.
//
// The judge used to see only a single command, with no way to know the call was
// part of an authorized engagement against registered targets, so it judged
// authentication probes against a target host as "sending credentials to a
// production mail service" (#1634; in fact an allowed password test). This
// exposes the task goal and its registered assets to the judge as platform
// facts: read-only from the DB, never model-generated content.

// TaskScope returns the task's human-written goal, the registered target hosts
// (deduplicated, capped) and the total count. hostLimit <= 0 defaults to 12.
func (d *DB) TaskScope(taskID int64, hostLimit int) (goal string, hosts []string, total int, err error) {
	if hostLimit <= 0 {
		hostLimit = 12
	}
	if e := d.QueryRow(`SELECT COALESCE(goal, '') FROM tasks WHERE id = $1`, taskID).Scan(&goal); e != nil {
		err = e
		return
	}
	rows, qerr := d.Query(`
		SELECT DISTINCT COALESCE(NULLIF(domain, ''), NULLIF(ip, '')) AS host
		FROM assets
		WHERE $1 = ANY(task_ids)
		  AND (domain <> '' OR ip <> '')
		  AND COALESCE(NULLIF(domain, ''), NULLIF(ip, '')) IS NOT NULL
		ORDER BY 1
		LIMIT $2`, taskID, hostLimit)
	if qerr != nil {
		err = qerr
		return
	}
	defer rows.Close()
	for rows.Next() {
		var h *string
		if rows.Scan(&h) == nil && h != nil && *h != "" {
			hosts = append(hosts, *h)
		}
	}
	if cerr := rows.Err(); cerr != nil {
		err = cerr
		return
	}
	_ = d.QueryRow(`
		SELECT COUNT(DISTINCT COALESCE(NULLIF(domain, ''), NULLIF(ip, '')))
		FROM assets
		WHERE $1 = ANY(task_ids)
		  AND (domain <> '' OR ip <> '')
		  AND COALESCE(NULLIF(domain, ''), NULLIF(ip, '')) IS NOT NULL`, taskID).Scan(&total)
	return
}
