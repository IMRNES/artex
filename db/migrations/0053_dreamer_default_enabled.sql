-- Auto-enable Dreamer by default for all existing and future tasks.
-- Existing rows are preserved via ON CONFLICT DO NOTHING so an explicit
-- per-task opt-out remains respected.
ALTER TABLE task_dreamer_state ALTER COLUMN enabled SET DEFAULT true;

INSERT INTO task_dreamer_state(task_id, enabled)
SELECT id, true FROM tasks
WHERE deleted_at IS NULL AND archived_at IS NULL
ON CONFLICT (task_id) DO NOTHING;

CREATE OR REPLACE FUNCTION init_task_dreamer_state() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO task_dreamer_state(task_id, enabled)
    VALUES (NEW.id, true)
    ON CONFLICT (task_id) DO NOTHING;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS init_task_dreamer_state ON tasks;
CREATE TRIGGER init_task_dreamer_state
AFTER INSERT ON tasks
FOR EACH ROW
EXECUTE FUNCTION init_task_dreamer_state();
