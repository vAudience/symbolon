// SPDX-License-Identifier: Apache-2.0

package sqlstore

import (
	"context"

	"github.com/vaudience/symbolon"
)

var _ symbolon.SubjectStore = (*Store)(nil)

const (
	sqlPurgeSubjectCodes    = `DELETE FROM symbolon_auth_codes WHERE subject_id = $1`
	sqlPurgeSubjectDevices  = `DELETE FROM symbolon_device_grants WHERE subject_id = $1`
	sqlPurgeSubjectFamilies = `DELETE FROM symbolon_token_families WHERE subject_id = $1`
	//nolint:gosec // G101: a statement on the tokens table, not a credential
	sqlPurgeSubjectTokens = `DELETE FROM symbolon_tokens WHERE subject_id = $1`
)

// PurgeSubject implements symbolon.SubjectStore. The deletes run in the
// global lock order (codes, then device grants, which no code path holds
// together with a code, then families, then tokens), so a purge waits for
// a running exchange, poll or refresh instead of deadlocking with it; a
// token such a call mints after its family is gone is caught by the
// token delete, which runs last in the same transaction.
func (s *Store) PurgeSubject(ctx context.Context, subjectID string) (symbolon.SubjectPurged, error) {
	var out symbolon.SubjectPurged
	err := s.Write(ctx, func(ctx context.Context, tx symbolon.StoreTx) error {
		out = symbolon.SubjectPurged{}
		ex := tx.Executor()
		var err error
		if out.Codes, err = affected(ex.ExecContext(ctx, sqlPurgeSubjectCodes, subjectID)); err != nil {
			return err
		}
		if out.Devices, err = affected(ex.ExecContext(ctx, sqlPurgeSubjectDevices, subjectID)); err != nil {
			return err
		}
		if out.Grants, err = affected(ex.ExecContext(ctx, sqlPurgeSubjectFamilies, subjectID)); err != nil {
			return err
		}
		out.Tokens, err = affected(ex.ExecContext(ctx, sqlPurgeSubjectTokens, subjectID))
		return err
	})
	return out, err
}
