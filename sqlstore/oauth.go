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
    created_at, expires_at, last_refreshed_at, revoked_at, revoked_reason`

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
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
ON CONFLICT (id) DO NOTHING`

	sqlGetFamily = `SELECT ` + familyColumns + ` FROM symbolon_token_families WHERE id = $1`

	sqlCountLiveFamilies = `SELECT COUNT(*) FROM symbolon_token_families
WHERE org_id = $1 AND subject_id = $2 AND revoked_at IS NULL AND expires_at > $3`

	sqlListFamilies = `SELECT ` + familyColumns + ` FROM symbolon_token_families
WHERE org_id = $1 AND subject_id = $2 AND revoked_at IS NULL AND expires_at > $3
ORDER BY created_at, id
LIMIT $4`

	sqlTouchFamily = `UPDATE symbolon_token_families SET last_refreshed_at = $1 WHERE id = $2`

	sqlRevokeFamily = `UPDATE symbolon_token_families SET revoked_at = $1, revoked_reason = $2
WHERE id = $3 AND revoked_at IS NULL`

	sqlRevokeFamilyTokens = `UPDATE symbolon_tokens SET revoked_at = $1, revoked_reason = $2
WHERE family_id = $3 AND revoked_at IS NULL`

	sqlRevokeFamilies = `UPDATE symbolon_token_families SET revoked_at = $1, revoked_reason = $2
WHERE org_id = $3 AND revoked_at IS NULL AND (CAST($4 AS TEXT) = '' OR subject_id = $4)`

	sqlPurgeAuthCodes = `DELETE FROM symbolon_auth_codes WHERE expires_at < $1`

	//nolint:gosec // G101: a statement on the tokens table, not a credential
	sqlPurgeFamilyTokens = `DELETE FROM symbolon_tokens WHERE family_id IN (
    SELECT id FROM symbolon_token_families WHERE expires_at < $1)`

	sqlPurgeFamilies = `DELETE FROM symbolon_token_families WHERE expires_at < $1`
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
		&created, &expires, &refreshed, &revoked, &reason)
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
func (s *Store) PurgeOAuth(ctx context.Context, before time.Time) (int64, error) {
	var total int64
	err := s.Write(ctx, func(ctx context.Context, tx symbolon.StoreTx) error {
		ex := tx.Executor()
		at := dbTime(before)
		res, err := ex.ExecContext(ctx, sqlPurgeAuthCodes, at)
		if err != nil {
			return err
		}
		codes, err := res.RowsAffected()
		if err != nil {
			return err
		}
		// Tokens first: they reference their family by id.
		if _, err := ex.ExecContext(ctx, sqlPurgeFamilyTokens, at); err != nil {
			return err
		}
		res, err = ex.ExecContext(ctx, sqlPurgeFamilies, at)
		if err != nil {
			return err
		}
		fams, err := res.RowsAffected()
		if err != nil {
			return err
		}
		total = codes + fams
		return nil
	})
	return total, err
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
		dbTime(r.CreatedAt), dbTime(r.ExpiresAt), optTime(r.LastRefreshedAt), optTime(r.RevokedAt), optText(r.RevokedReason)))
}

func (t storeTx) GetFamily(ctx context.Context, id string) (symbolon.FamilyRecord, error) {
	return scanFamily(t.ex.QueryRowContext(ctx, sqlGetFamily, id))
}

func (t storeTx) CountLiveFamilies(ctx context.Context, orgID, subjectID string, now time.Time) (int64, error) {
	var n int64
	err := t.ex.QueryRowContext(ctx, sqlCountLiveFamilies, orgID, subjectID, dbTime(now)).Scan(&n)
	return n, err
}

func (t storeTx) TouchFamily(ctx context.Context, id string, at time.Time) error {
	_, err := t.ex.ExecContext(ctx, sqlTouchFamily, dbTime(at), id)
	return err
}

func (t storeTx) RevokeFamily(ctx context.Context, id string, at time.Time, reason symbolon.RevokeReason) (int64, error) {
	if _, err := t.ex.ExecContext(ctx, sqlRevokeFamily, dbTime(at), string(reason), id); err != nil {
		return 0, err
	}
	return affected(t.ex.ExecContext(ctx, sqlRevokeFamilyTokens, dbTime(at), string(reason), id))
}

func (t storeTx) RevokeFamilies(ctx context.Context, orgID, subjectID string, at time.Time, reason symbolon.RevokeReason) (int64, error) {
	return affected(t.ex.ExecContext(ctx, sqlRevokeFamilies, dbTime(at), string(reason), orgID, subjectID))
}
