-- Honeypot Orchestrator — Migration 002: Multi-Protocol Service & Deployment Correlation
-- Idempotent & backward-compatible with existing Web honeypot telemetry.

ALTER TABLE sessions
    ADD COLUMN IF NOT EXISTS service_type TEXT
        CHECK (service_type IN ('web', 'ssh', 'unknown'));

ALTER TABLE sessions
    ADD COLUMN IF NOT EXISTS deployment_id TEXT;

UPDATE sessions
SET service_type = CASE
    WHEN protocol = 'ssh'  THEN 'ssh'
    WHEN protocol = 'http' THEN 'web'
    ELSE 'unknown'
END
WHERE service_type IS NULL;

CREATE INDEX IF NOT EXISTS idx_sessions_service_type  ON sessions(service_type);
CREATE INDEX IF NOT EXISTS idx_sessions_deployment_id ON sessions(deployment_id);
CREATE INDEX IF NOT EXISTS idx_events_protocol        ON events(protocol);
