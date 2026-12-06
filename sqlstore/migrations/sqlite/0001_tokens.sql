-- symbolon 0001: tokens (SQLite). Times are fixed-width UTC TEXT, which
-- sorts and compares like the PostgreSQL timestamptz columns. kind has no
-- CHECK: the library validates it, and SQLite cannot drop a CHECK without a
-- table rebuild.
CREATE TABLE symbolon_tokens (
    id             TEXT PRIMARY KEY,
    kind           TEXT NOT NULL,
    prefix         TEXT NOT NULL,
    hash_alg       INTEGER NOT NULL,
    token_hash     TEXT NOT NULL,
    name           TEXT NOT NULL,
    subject_type   TEXT NOT NULL,
    subject_id     TEXT NOT NULL,
    org_id         TEXT NOT NULL,
    created_by     TEXT,
    client_id      TEXT,
    resource       TEXT,
    family_id      TEXT,
    metadata       TEXT,
    scopes         TEXT NOT NULL,
    created_at     TEXT NOT NULL,
    expires_at     TEXT NOT NULL,
    last_used_at   TEXT,
    last_used_ip   TEXT,
    revoked_at     TEXT,
    revoked_reason TEXT,
    replaced_by    TEXT
);
CREATE INDEX symbolon_tokens_org_created ON symbolon_tokens (org_id, created_at, id);
