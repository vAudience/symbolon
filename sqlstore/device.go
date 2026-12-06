// SPDX-License-Identifier: Apache-2.0

package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/vaudience/symbolon"
)

var (
	_ symbolon.DeviceStore   = (*Store)(nil)
	_ symbolon.DeviceStoreTx = storeTx{}
)

// deviceColumns is a column list, not a credential.
//
//nolint:gosec // G101: column names, among them device_code_hash
const deviceColumns = `id, hash_alg, device_code_hash, user_code_hash, status, client_id, scopes_requested,
    name_hint, request_ip, request_source, org_id, subject_type, subject_id, decided_by, scopes_approved, token_name,
    token_expires_at, decided_at, interval_s, last_poll_at, created_at, expires_at, token_id`

const (
	sqlInsertDevice = `INSERT INTO symbolon_device_grants (` + deviceColumns + `)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23)
ON CONFLICT DO NOTHING`

	sqlGetDevice = `SELECT ` + deviceColumns + ` FROM symbolon_device_grants WHERE id = $1`

	// The partial unique index allows at most one pending row per user
	// code hash, so this reads at most one row.
	sqlDeviceByUserCode = `SELECT ` + deviceColumns + ` FROM symbolon_device_grants
WHERE user_code_hash = $1 AND status = 'pending' AND expires_at > $2`

	sqlCountPendingDevices = `SELECT COUNT(*) FROM symbolon_device_grants
WHERE status = 'pending' AND expires_at > $1`

	sqlCountPendingDevicesFrom = `SELECT COUNT(*) FROM symbolon_device_grants
WHERE status = 'pending' AND expires_at > $1 AND request_source = $2`

	// Bounded, so the opportunistic purge in StartDevice costs little.
	sqlPurgeExpiredDevices = `DELETE FROM symbolon_device_grants WHERE id IN (
    SELECT id FROM symbolon_device_grants WHERE expires_at < $1 ORDER BY expires_at LIMIT $2)`

	// sqlDecideDevice is the arbiter between a concurrent approve and deny:
	// only one sees the row pending.
	sqlDecideDevice = `UPDATE symbolon_device_grants
SET status = $1, org_id = $2, subject_type = $3, subject_id = $4, decided_by = $5, scopes_approved = $6,
    token_name = $7, token_expires_at = $8, decided_at = $9
WHERE id = $10 AND status = 'pending' AND expires_at > $9`

	// sqlPollDevice is the arbiter between concurrent polls: a second poll
	// re-reads last_poll_at after the first committed and no longer
	// matches.
	sqlPollDevice = `UPDATE symbolon_device_grants SET last_poll_at = $1
WHERE id = $2 AND interval_s = $3 AND (last_poll_at IS NULL OR last_poll_at <= $4)`

	sqlSlowDownDevice = `UPDATE symbolon_device_grants
SET interval_s = CASE WHEN interval_s + $1 > $2 THEN $2 ELSE interval_s + $1 END,
    last_poll_at = CASE WHEN last_poll_at IS NULL OR last_poll_at < $3 THEN $3 ELSE last_poll_at END
WHERE id = $4`

	// sqlConsumeDevice is the arbiter between concurrent exchanges of one
	// approved grant: exactly one mints a token.
	sqlConsumeDevice = `UPDATE symbolon_device_grants SET status = 'consumed', token_id = $1
WHERE id = $2 AND status = 'approved' AND expires_at > $3`

	sqlPurgeDevices = `DELETE FROM symbolon_device_grants WHERE expires_at < $1`
)

func scanDevice(row rowScanner) (symbolon.DeviceRecord, error) {
	var (
		r                                                          symbolon.DeviceRecord
		status                                                     string
		hint, ip, org, subType, subID, decidedBy, scopes, name, tk sql.NullString
		tokenExp, decided, lastPoll                                nullTime
		created, expires                                           dbTime
	)
	err := row.Scan(&r.ID, &r.HashAlg, &r.DeviceCodeHash, &r.UserCodeHash, &status, &r.ClientID, &r.ScopesRequested,
		&hint, &ip, &r.RequestSource, &org, &subType, &subID, &decidedBy, &scopes, &name,
		&tokenExp, &decided, &r.IntervalS, &lastPoll, &created, &expires, &tk)
	if errors.Is(err, sql.ErrNoRows) {
		return symbolon.DeviceRecord{}, symbolon.ErrNotFound
	}
	if err != nil {
		return symbolon.DeviceRecord{}, err
	}
	r.Status = symbolon.DeviceStatus(status)
	r.NameHint, r.RequestIP, r.OrgID, r.SubjectType, r.SubjectID = hint.String, ip.String, org.String, subType.String, subID.String
	r.DecidedBy, r.ScopesApproved, r.TokenName, r.TokenID = decidedBy.String, scopes.String, name.String, tk.String
	r.TokenExpiresAt, r.DecidedAt, r.LastPollAt = tokenExp.ptr(), decided.ptr(), lastPoll.ptr()
	r.CreatedAt, r.ExpiresAt = time.Time(created), time.Time(expires)
	return r, nil
}

// DeviceByUserCode implements symbolon.DeviceStore.
func (s *Store) DeviceByUserCode(ctx context.Context, userCodeHash string, now time.Time) (symbolon.DeviceRecord, error) {
	return scanDevice(s.reader.QueryRowContext(ctx, sqlDeviceByUserCode, userCodeHash, dbTime(now)))
}

// GetDevice implements symbolon.DeviceStore.
func (s *Store) GetDevice(ctx context.Context, id string) (symbolon.DeviceRecord, error) {
	return scanDevice(s.reader.QueryRowContext(ctx, sqlGetDevice, id))
}

// PurgeDevices implements symbolon.DeviceStore.
func (s *Store) PurgeDevices(ctx context.Context, before time.Time) (int64, error) {
	res, err := s.writer.ExecContext(ctx, sqlPurgeDevices, dbTime(before))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (t storeTx) InsertDevice(ctx context.Context, r symbolon.DeviceRecord) error {
	res, err := t.ex.ExecContext(ctx, sqlInsertDevice,
		r.ID, r.HashAlg, r.DeviceCodeHash, r.UserCodeHash, string(r.Status), r.ClientID, r.ScopesRequested,
		optText(r.NameHint), optText(r.RequestIP), r.RequestSource, optText(r.OrgID), optText(r.SubjectType), optText(r.SubjectID),
		optText(r.DecidedBy), optText(r.ScopesApproved), optText(r.TokenName),
		optTime(r.TokenExpiresAt), optTime(r.DecidedAt), r.IntervalS, optTime(r.LastPollAt),
		dbTime(r.CreatedAt), dbTime(r.ExpiresAt), optText(r.TokenID))
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return symbolon.ErrDuplicateID
	}
	return nil
}

func (t storeTx) CountPendingDevices(ctx context.Context, now time.Time) (int64, error) {
	var n int64
	err := t.ex.QueryRowContext(ctx, sqlCountPendingDevices, dbTime(now)).Scan(&n)
	return n, err
}

func (t storeTx) CountPendingDevicesFrom(ctx context.Context, source string, now time.Time) (int64, error) {
	var n int64
	err := t.ex.QueryRowContext(ctx, sqlCountPendingDevicesFrom, dbTime(now), source).Scan(&n)
	return n, err
}

func (t storeTx) PurgeExpiredDevices(ctx context.Context, before time.Time, limit int) (int64, error) {
	res, err := t.ex.ExecContext(ctx, sqlPurgeExpiredDevices, dbTime(before), limit)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (t storeTx) GetDevice(ctx context.Context, id string) (symbolon.DeviceRecord, error) {
	return scanDevice(t.ex.QueryRowContext(ctx, sqlGetDevice, id))
}

func (t storeTx) DeviceByUserCode(ctx context.Context, userCodeHash string, now time.Time) (symbolon.DeviceRecord, error) {
	return scanDevice(t.ex.QueryRowContext(ctx, sqlDeviceByUserCode, userCodeHash, dbTime(now)))
}

func (t storeTx) DecideDevice(ctx context.Context, d symbolon.DeviceDecision) (int64, error) {
	res, err := t.ex.ExecContext(ctx, sqlDecideDevice,
		string(d.Status), optText(d.OrgID), optText(d.SubjectType), optText(d.SubjectID), optText(d.DecidedBy),
		optText(d.ScopesApproved), optText(d.TokenName), optTime(d.TokenExpiresAt), dbTime(d.At), d.ID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (t storeTx) PollDevice(ctx context.Context, id string, intervalS int, notAfter, at time.Time) (int64, error) {
	res, err := t.ex.ExecContext(ctx, sqlPollDevice, dbTime(at), id, intervalS, dbTime(notAfter))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (t storeTx) SlowDownDevice(ctx context.Context, id string, stepS, maxS int, at time.Time) error {
	_, err := t.ex.ExecContext(ctx, sqlSlowDownDevice, stepS, maxS, dbTime(at), id)
	return err
}

func (t storeTx) ConsumeDevice(ctx context.Context, id, tokenID string, now time.Time) (int64, error) {
	res, err := t.ex.ExecContext(ctx, sqlConsumeDevice, tokenID, id, dbTime(now))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
