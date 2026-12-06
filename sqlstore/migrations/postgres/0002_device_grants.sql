-- symbolon 0002: device authorization grants (RFC 8628). A row holds only
-- hashes of the device code and the user code, never either code. The
-- token is minted when the device polls after approval, so no secret is
-- ever stored for later pickup. status has no CHECK, like kind in 0001: the
-- library validates it, and SQLite cannot drop a CHECK without a rebuild.
CREATE TABLE symbolon_device_grants (
    id               TEXT PRIMARY KEY,
    hash_alg         SMALLINT NOT NULL,
    device_code_hash TEXT NOT NULL,
    user_code_hash   TEXT NOT NULL,
    status           TEXT NOT NULL,
    client_id        TEXT NOT NULL,
    scopes_requested TEXT NOT NULL,
    name_hint        TEXT,
    request_ip       TEXT,
    request_source   TEXT NOT NULL,
    org_id           TEXT,
    subject_type     TEXT,
    subject_id       TEXT,
    decided_by       TEXT,
    scopes_approved  TEXT,
    token_name       TEXT,
    token_expires_at TIMESTAMPTZ,
    decided_at       TIMESTAMPTZ,
    interval_s       INTEGER NOT NULL,
    last_poll_at     TIMESTAMPTZ,
    created_at       TIMESTAMPTZ NOT NULL,
    expires_at       TIMESTAMPTZ NOT NULL,
    token_id         TEXT
);
-- At most one pending grant per user code: a collision makes StartDevice
-- draw a new code instead of letting one approval match two devices.
CREATE UNIQUE INDEX symbolon_device_grants_user_code ON symbolon_device_grants (user_code_hash) WHERE status = 'pending';
-- The per-source cap counts pending grants of one source (an IPv4 address,
-- an IPv6 /64, or '' for grants started without an address).
CREATE INDEX symbolon_device_grants_source ON symbolon_device_grants (request_source) WHERE status = 'pending';
CREATE INDEX symbolon_device_grants_expires ON symbolon_device_grants (expires_at);
