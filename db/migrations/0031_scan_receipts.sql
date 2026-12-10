-- Scan receipts: one row per scanner run a task actually performed.
--
-- The audit found that a task could be declared complete without any scanner
-- ever running, and that a zero-match scan left no trace at all: an empty nuclei
-- output and a nuclei that never started looked identical. Finding counts cannot
-- tell those apart, so the run itself is recorded here.
--
-- A receipt is written when the tool starts (status='running') and closed when
-- the ingest finishes (status='completed') or fails (status='failed'), and it
-- carries the scope snapshot it ran under. A skip is a receipt too
-- (status='skipped' with a reason): the audit's acceptance criterion is that a
-- relevant scanner either ran or was skipped with a visible reason, never
-- silently absent.
CREATE TABLE IF NOT EXISTS scan_receipts (
    id             BIGSERIAL PRIMARY KEY,
    task_id        BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    exploration_id BIGINT REFERENCES explorations(id) ON DELETE CASCADE,
    intent_id      BIGINT,
    -- The scanner, as the worker names it (nuclei, httpx, ffuf, ...). Not a
    -- foreign key: a receipt outlives a catalog edit.
    tool           TEXT NOT NULL,
    -- The ingest format the output was read as (nuclei-jsonl, ffuf-json, ...),
    -- empty for a receipt that never produced output.
    format         TEXT NOT NULL DEFAULT '',
    -- The target this run covered, as the worker passed it (host, URL or CIDR).
    target         TEXT NOT NULL DEFAULT '',
    -- The scope the run was authorized under, frozen at start: a later approval
    -- must not retroactively justify a scan, and a revoked one must not erase
    -- what it covered.
    scope_domains  TEXT[] NOT NULL DEFAULT '{}',
    scope_cidrs    TEXT[] NOT NULL DEFAULT '{}',
    -- running | completed | failed | skipped
    status         TEXT NOT NULL CHECK (status IN ('running','completed','failed','skipped')),
    -- Why a run failed or was skipped, in the worker's own words. Required for
    -- failed and skipped so "no receipt" and "no reason" cannot both be silent.
    reason         TEXT NOT NULL DEFAULT '',
    -- Where the output was written and what it hashed to. Empty when the run
    -- produced nothing.
    output_path    TEXT NOT NULL DEFAULT '',
    output_sha256  TEXT NOT NULL DEFAULT '',
    -- What the ingest turned the output into. Zero is a real, recorded answer
    -- (a zero-match scan), which is the whole point of the row.
    assets_written INTEGER NOT NULL DEFAULT 0,
    facts_written  INTEGER NOT NULL DEFAULT 0,
    events         INTEGER NOT NULL DEFAULT 0,
    -- The tool version and template set the run used, when the worker knows it.
    tool_version   TEXT NOT NULL DEFAULT '',
    template_set   TEXT NOT NULL DEFAULT '',
    -- The scanner's exit status. NULL when the run never started a process (a
    -- skip) or the ingest path cannot see it; 0 is a clean run, and a non-zero
    -- code is recorded even when the output still parsed, because a scanner
    -- that exited 1 after writing partial output is not a clean assessment.
    exit_code      INTEGER,
    started_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at    TIMESTAMPTZ,
    -- A failed or skipped receipt must say why; a completed one must not be
    -- left looking like a skip.
    CONSTRAINT scan_receipts_reason_present CHECK (
        status NOT IN ('failed','skipped') OR length(btrim(reason)) > 0
    )
);
CREATE INDEX IF NOT EXISTS idx_scan_receipts_task ON scan_receipts(task_id, started_at DESC);
CREATE INDEX IF NOT EXISTS idx_scan_receipts_task_tool ON scan_receipts(task_id, tool);
-- The completion gate reads the completed receipts of one task, so keep that
-- lookup cheap: it runs on every prove_goal and goal_met.
CREATE INDEX IF NOT EXISTS idx_scan_receipts_task_status ON scan_receipts(task_id, status);
