-- Migration 003: Host-enriched VM SSH study metadata (participant_id, condition, ts_host_utc)

ALTER TABLE sessions
    ADD COLUMN IF NOT EXISTS participant_id TEXT DEFAULT '';

ALTER TABLE sessions
    ADD COLUMN IF NOT EXISTS condition TEXT DEFAULT '';

ALTER TABLE events
    ADD COLUMN IF NOT EXISTS ts_host_utc TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS participant_id TEXT DEFAULT '',
    ADD COLUMN IF NOT EXISTS condition TEXT DEFAULT '';

CREATE INDEX IF NOT EXISTS idx_sessions_participant ON sessions (participant_id) WHERE participant_id <> '';
CREATE INDEX IF NOT EXISTS idx_sessions_condition   ON sessions (condition)      WHERE condition <> '';
CREATE INDEX IF NOT EXISTS idx_events_ts_host_utc   ON events (ts_host_utc DESC);
