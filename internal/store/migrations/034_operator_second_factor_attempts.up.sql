CREATE TABLE IF NOT EXISTS operator_second_factor_attempts (
    operator_id TEXT PRIMARY KEY NOT NULL REFERENCES operators(id) ON DELETE CASCADE,
    attempts    INTEGER NOT NULL,
    expires_at  INTEGER NOT NULL
);
