-- SaveGuide upserts by title; without a unique constraint concurrent calls for
-- the same task+title both pass the existence check and insert duplicate rows.
-- Add a unique index on (task_id, title) so ON CONFLICT upsert is safe.

CREATE UNIQUE INDEX IF NOT EXISTS idx_task_guides_task_title
    ON task_guides(task_id, title);
