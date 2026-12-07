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
	_ symbolon.OAuthStore   = (*Store)(nil)
	_ symbolon.OAuthStoreTx = storeTx{}
)

// authCodeColumns is a column list, not a credential.
//
//nolint:gosec // G101: column names, among them code_hash
const authCodeColumns = `id, hash_alg, code_hash, client_id, redirect_uri, code_challenge, resource, scopes,
    org_id, subject_type, subject_id, created_by, token_name, family_id, created_at, expires_at, consumed_at`

const familyColumns = `id, org_id, subject_type, subject_id, client_id, resource, scopes, name, created_by,
    created_at, expires_at, last_refreshed_at, refresh_count, revoked_at, revoked_reason`

const (
	sqlInsertAuthCode = `INSERT INTO symbolon_auth_codes (` + authCodeColumns + `)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)
ON CONFLICT (id) DO NOTHING`

	sqlGetAuthCode = `SELECT ` + authCodeColumns + ` FROM symbolon_auth_codes WHERE id = $1`

	// sqlConsumeAuthCode is the arbiter between concurrent exchanges of one
	// code: only one sees it unconsumed.
	sqlConsumeAuthCode = `UPDATE symbolon_auth_codes SET consumed_at = $1
WHERE id = $2 AND consumed_at IS NULL AND expires_at > $1`

	sqlInsertFamily = `INSERT INTO symbolon_token_families (` + familyColumns + `)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
ON CONFLICT (id) DO NOTHING`

	sqlGetFamily = `SELECT ` + familyColumns + ` FROM symbolon_token_families WHERE id = $1`

	sqlCountLiveFamilies = `SELECT COUNT(*) FROM symbolon_token_families
WHERE org_id = $1 AND subject_id = $2 AND revoked_at IS NULL AND expires_at > $3`

	sqlListFamilies = `SELECT ` + familyColumns + ` FROM symbolon_token_families
WHERE org_id = $1 AND subject_id = $2 AND revoked_at IS NULL AND expires_at > $3
ORDER BY created_at, id
LIMIT $4`

	// sqlTouchFamily is a refresh's first write: it locks the family row
	// before any token row, counts the rotation, and refuses a revoked or
	// expired family, or one that used up its rotations ($3).
	sqlTouchFamily = `UPDATE symbolon_token_families SET last_refreshed_at = $1, refresh_count = refresh_count + 1
WHERE id = $2 AND revoked_at IS NULL AND expires_at > $1 AND refresh_count < $3`

	// The revocations never lock an expired family or code: those belong
	// to the purge, which so shares no row with a revocation and cannot
	// deadlock with one (an expired grant mints and verifies nothing).
	sqlRevokeFamily = `UPDATE symbolon_token_families SET revoked_at = $1, revoked_reason = $2
WHERE id = $3 AND revoked_at IS NULL AND expires_at > $1`

	sqlRevokeFamilyTokens = `UPDATE symbolon_tokens SET revoked_at = $1, revoked_reason = $2
WHERE family_id = $3 AND revoked_at IS NULL`

	sqlRevokeFamilies = `UPDATE symbolon_token_families SET revoked_at = $1, revoked_reason = $2
WHERE org_id = $3 AND revoked_at IS NULL AND expires_at > $1 AND (CAST($4 AS TEXT) = '' OR subject_id = $4)`

	sqlInvalidateAuthCodes = `UPDATE symbolon_auth_codes SET consumed_at = $1
WHERE org_id = $2 AND consumed_at IS NULL AND expires_at > $4 AND (CAST($3 AS TEXT) = '' OR subject_id = $3)`

	// sqlPruneFamilyTokens drops a family's access tokens that expired
	// unrevoked: they can do nothing and record nothing. Rotated refresh
	// tokens stay until the family is purged, so a reuse is detected for
	// the grant's whole life; the rotation cap bounds them.
	//nolint:gosec // G101: a statement on the tokens table, not a credential
	sqlPruneFamilyTokens = `DELETE FROM symbolon_tokens WHERE family_id = $1 AND kind = $3 AND expires_at <= $2
  AND revoked_at IS NULL`

	sqlExpiredFamilies = `SELECT id FROM symbolon_token_families WHERE expires_at < $1 ORDER BY expires_at, id LIMIT $2`

	//nolint:gosec // G101: a statement on the tokens table, not a credential
	sqlPurgeFamilyTokens = `DELETE FROM symbolon_tokens WHERE family_id = $1`

	sqlPurgeFamily = `DELETE FROM symbolon_token_families WHERE id = $1`

	// A consumed code stays while its family exists: replaying it must
	// still find the grant to revoke.
	sqlPurgeAuthCodes = `DELETE FROM symbolon_auth_codes WHERE id IN (
    SELECT c.id FROM symbolon_auth_codes c
    WHERE c.expires_at < $1
      AND (c.consumed_at IS NULL OR NOT EXISTS (SELECT 1 FROM symbolon_token_families f WHERE f.id = c.family_id))
    ORDER BY c.expires_at, c.id LIMIT $2)`
)

func scanAuthCode(row rowScanner) (symbolon.AuthCodeRecord, error) {
	var (
		r                symbolon.AuthCodeRecord
		createdBy        sql.NullString
		created, expires dbTime
		consumed         nullTime
	)
	err := row.Scan(&r.ID, &r.HashAlg, &r.CodeHash, &r.ClientID, &r.RedirectURI, &r.CodeChallenge, &r.Resource, &r.Scopes,
		&r.OrgID, &r.SubjectType, &r.SubjectID, &createdBy, &r.TokenName, &r.FamilyID, &created, &expires, &consumed)
	if errors.Is(err, sql.ErrNoRows) {
		return symbolon.AuthCodeRecord{}, symbolon.ErrNotFound
	}
	if err != nil {
		return symbolon.AuthCodeRecord{}, err
	}
	r.CreatedBy = createdBy.String
	r.CreatedAt, r.ExpiresAt, r.ConsumedAt = time.Time(created), time.Time(expires), consumed.ptr()
	return r, nil
}

func scanFamily(row rowScanner) (symbolon.FamilyRecord, error) {
	var (
		r                  symbolon.FamilyRecord
		createdBy, reason  sql.NullString
		created, expires   dbTime
		refreshed, revoked nullTime
	)
	err := row.Scan(&r.ID, &r.OrgID, &r.SubjectType, &r.SubjectID, &r.ClientID, &r.Resource, &r.Scopes, &r.Name, &createdBy,
		&created, &expires, &refreshed, &r.RefreshCount, &revoked, &reason)
	if errors.Is(err, sql.ErrNoRows) {
		return symbolon.FamilyRecord{}, symbolon.ErrNotFound
	}
	if err != nil {
		return symbolon.FamilyRecord{}, err
	}
	r.CreatedBy, r.RevokedReason = createdBy.String, reason.String
	r.CreatedAt, r.ExpiresAt = time.Time(created), time.Time(expires)
	r.LastRefreshedAt, r.RevokedAt = refreshed.ptr(), revoked.ptr()
	return r, nil
}

// GetAuthCode implements symbolon.OAuthStore.
func (s *Store) GetAuthCode(ctx context.Context, id string) (symbolon.AuthCodeRecord, error) {
	return scanAuthCode(s.reader.QueryRowContext(ctx, sqlGetAuthCode, id))
}

// ListFamilies implements symbolon.OAuthStore.
func (s *Store) ListFamilies(ctx context.Context, q symbolon.FamilyQuery) ([]symbolon.FamilyRecord, error) {
	rows, err := s.reader.QueryContext(ctx, sqlListFamilies, q.OrgID, q.SubjectID, dbTime(q.Now), q.Limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []symbolon.FamilyRecord
	for rows.Next() {
		r, err := scanFamily(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// PurgeOAuth implements symbolon.OAuthStore.
func (s *Store) PurgeOAuth(ctx context.Context, before time.Time, limit int) (symbolon.OAuthPurged, error) {
	var out symbolon.OAuthPurged
	err := s.Write(ctx, func(ctx context.Context, tx symbolon.StoreTx) error {
		out = symbolon.OAuthPurged{}
		ex := tx.Executor()
		at := dbTime(before)
		ids, err := expiredFamilies(ctx, ex, at, limit)
		if err != nil {
			return err
		}
		// Family row first, then its tokens: the global order (codes,
		// families, tokens). No foreign key ties them. The expired codes
		// go last; no revocation or exchange touches an expired code.
		for _, id := range ids {
			if _, err := ex.ExecContext(ctx, sqlPurgeFamily, id); err != nil {
				return err
			}
			if _, err := ex.ExecContext(ctx, sqlPurgeFamilyTokens, id); err != nil {
				return err
			}
		}
		out.Grants = int64(len(ids))
		out.Codes, err = affected(ex.ExecContext(ctx, sqlPurgeAuthCodes, at, limit))
		return err
	})
	return out, err
}

// expiredFamilies reads one purge batch of family ids; the rows are closed
// before the deletes run on the same connection.
func expiredFamilies(ctx context.Context, ex symbolon.Executor, at any, limit int) ([]string, error) {
	rows, err := ex.QueryContext(ctx, sqlExpiredFamilies, at, limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func affected(res sql.Result, err error) (int64, error) {
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func insertedOne(res sql.Result, err error) error {
	n, err := affected(res, err)
	if err != nil {
		return err
	}
	if n == 0 {
		return symbolon.ErrDuplicateID
	}
	return nil
}

func (t storeTx) InsertAuthCode(ctx context.Context, r symbolon.AuthCodeRecord) error {
	return insertedOne(t.ex.ExecContext(ctx, sqlInsertAuthCode,
		r.ID, r.HashAlg, r.CodeHash, r.ClientID, r.RedirectURI, r.CodeChallenge, r.Resource, r.Scopes,
		r.OrgID, r.SubjectType, r.SubjectID, optText(r.CreatedBy), r.TokenName, r.FamilyID,
		dbTime(r.CreatedAt), dbTime(r.ExpiresAt), optTime(r.ConsumedAt)))
}

func (t storeTx) GetAuthCode(ctx context.Context, id string) (symbolon.AuthCodeRecord, error) {
	return scanAuthCode(t.ex.QueryRowContext(ctx, sqlGetAuthCode, id))
}

func (t storeTx) ConsumeAuthCode(ctx context.Context, id string, now time.Time) (int64, error) {
	return affected(t.ex.ExecContext(ctx, sqlConsumeAuthCode, dbTime(now), id))
}

func (t storeTx) InsertFamily(ctx context.Context, r symbolon.FamilyRecord) error {
	return insertedOne(t.ex.ExecContext(ctx, sqlInsertFamily,
		r.ID, r.OrgID, r.SubjectType, r.SubjectID, r.ClientID, r.Resource, r.Scopes, r.Name, optText(r.CreatedBy),
		dbTime(r.CreatedAt), dbTime(r.ExpiresAt), optTime(r.LastRefreshedAt), r.RefreshCount, optTime(r.RevokedAt), optText(r.RevokedReason)))
}

func (t storeTx) GetFamily(ctx context.Context, id string) (symbolon.FamilyRecord, error) {
	return scanFamily(t.ex.QueryRowContext(ctx, sqlGetFamily, id))
}

func (t storeTx) CountLiveFamilies(ctx context.Context, orgID, subjectID string, now time.Time) (int64, error) {
	var n int64
	err := t.ex.QueryRowContext(ctx, sqlCountLiveFamilies, orgID, subjectID, dbTime(now)).Scan(&n)
	return n, err
}

func (t storeTx) TouchFamily(ctx context.Context, id string, at time.Time, maxRefreshes int) (int64, error) {
	return affected(t.ex.ExecContext(ctx, sqlTouchFamily, dbTime(at), id, maxRefreshes))
}

func (t storeTx) RevokeFamily(ctx context.Context, id string, at time.Time, reason symbolon.RevokeReason) (bool, int64, error) {
	fam, err := affected(t.ex.ExecContext(ctx, sqlRevokeFamily, dbTime(at), string(reason), id))
	if err != nil || fam != 1 {
		// Already revoked, expired or unknown: its tokens were revoked
		// with it, expired with it, or never existed.
		return false, 0, err
	}
	toks, err := affected(t.ex.ExecContext(ctx, sqlRevokeFamilyTokens, dbTime(at), string(reason), id))
	return true, toks, err
}

func (t storeTx) PruneFamilyTokens(ctx context.Context, familyID string, at time.Time) (int64, error) {
	return affected(t.ex.ExecContext(ctx, sqlPruneFamilyTokens, familyID, dbTime(at), string(symbolon.KindAccess)))
}

func (t storeTx) InvalidateAuthCodes(ctx context.Context, orgID, subjectID string, at, expiredAfter time.Time) (int64, error) {
	return affected(t.ex.ExecContext(ctx, sqlInvalidateAuthCodes, dbTime(at), orgID, subjectID, dbTime(expiredAfter)))
}

func (t storeTx) RevokeFamilies(ctx context.Context, orgID, subjectID string, at time.Time, reason symbolon.RevokeReason) (int64, error) {
	return affected(t.ex.ExecContext(ctx, sqlRevokeFamilies, dbTime(at), string(reason), orgID, subjectID))
}
