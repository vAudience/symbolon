-- symbolon 0003: the OAuth 2.1 authorization code grant (SQLite). Times are
-- fixed-width UTC TEXT, like 0001. A code row holds
-- only the hash of the code, never the code. A family is one consented
-- grant: its access and refresh tokens carry its id, it caps their life
-- (expires_at is absolute, so rotation never extends a grant forever), and
-- revoking it revokes every token it minted. Family token rows are deleted
-- only with their family, so a rotated refresh token stays recognisable
-- (reuse detection) for as long as its grant could live.
CREATE TABLE symbolon_token_families (
    id                TEXT PRIMARY KEY,
    org_id            TEXT NOT NULL,
    subject_type      TEXT NOT NULL,
    subject_id        TEXT NOT NULL,
    client_id         TEXT NOT NULL,
    resource          TEXT NOT NULL,
    scopes            TEXT NOT NULL,
    name              TEXT NOT NULL,
    created_by        TEXT,
    created_at        TEXT NOT NULL,
    expires_at        TEXT NOT NULL,
    last_refreshed_at TEXT,
    refresh_count     INTEGER NOT NULL,
    revoked_at        TEXT,
    revoked_reason    TEXT
);
CREATE INDEX symbolon_token_families_subject ON symbolon_token_families (org_id, subject_id, created_at, id);
CREATE INDEX symbolon_token_families_expires ON symbolon_token_families (expires_at);
CREATE TABLE symbolon_auth_codes (
    id             TEXT PRIMARY KEY,
    hash_alg       INTEGER NOT NULL,
    code_hash      TEXT NOT NULL,
    client_id      TEXT NOT NULL,
    redirect_uri   TEXT NOT NULL,
    code_challenge TEXT NOT NULL,
    resource       TEXT NOT NULL,
    scopes         TEXT NOT NULL,
    org_id         TEXT NOT NULL,
    subject_type   TEXT NOT NULL,
    subject_id     TEXT NOT NULL,
    created_by     TEXT,
    token_name     TEXT NOT NULL,
    family_id      TEXT NOT NULL,
    created_at     TEXT NOT NULL,
    expires_at     TEXT NOT NULL,
    consumed_at    TEXT
);
CREATE INDEX symbolon_auth_codes_expires ON symbolon_auth_codes (expires_at);
-- RevokeAll invalidates a subject's pending codes.
CREATE INDEX symbolon_auth_codes_subject ON symbolon_auth_codes (org_id, subject_id) WHERE consumed_at IS NULL;
CREATE INDEX symbolon_tokens_family ON symbolon_tokens (family_id) WHERE family_id IS NOT NULL;
