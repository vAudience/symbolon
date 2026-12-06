-- symbolon 0001: tokens. Every column the device flow and the OAuth
-- authorization server need is here from the start (nullable), so later
-- versions only add, never rebuild. kind has no CHECK on purpose: the
-- library validates it, and SQLite cannot drop a CHECK without a rebuild.
CREATE TABLE symbolon_tokens (
    id             TEXT PRIMARY KEY,
    kind           TEXT NOT NULL,
    prefix         TEXT NOT NULL,
    hash_alg       SMALLINT NOT NULL,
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
    created_at     TIMESTAMPTZ NOT NULL,
    expires_at     TIMESTAMPTZ NOT NULL,
    last_used_at   TIMESTAMPTZ,
    last_used_ip   TEXT,
    revoked_at     TIMESTAMPTZ,
    revoked_reason TEXT,
    replaced_by    TEXT
);
CREATE INDEX symbolon_tokens_org_created ON symbolon_tokens (org_id, created_at, id);
