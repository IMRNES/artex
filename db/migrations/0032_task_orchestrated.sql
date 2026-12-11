-- Persist the "already evaluated for follow-up" marker of the autonomy
-- orchestrator.
--
-- The orchestrator used to keep this in an in-memory map, so every restart made
-- every completed task eligible again: a task whose follow-up had already been
-- evaluated (including one deliberately skipped for depth/children/budget) was
-- re-evaluated and could spawn a duplicate child. The marker belongs to the task
-- row, where it also survives a second process running the same loop.
--
-- NULL means "not yet evaluated"; SetStatus clears it when a task leaves a
-- terminal state, so a revived task is evaluated again on its next completion.
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS orchestrated_at TIMESTAMPTZ;

-- Backfill: a task that already spawned children was necessarily evaluated, and
-- the orchestrator's own skip path marks such a task. Stamping it here keeps an
-- upgrade from re-evaluating the whole completed backlog once.
UPDATE tasks t
SET orchestrated_at = now()
WHERE t.orchestrated_at IS NULL
  AND EXISTS (SELECT 1 FROM tasks c WHERE c.parent_ref = t.id::text)
  AND EXISTS (SELECT 1 FROM tasks c WHERE c.parent_ref = t.id::text AND c.deleted_at IS NULL);
