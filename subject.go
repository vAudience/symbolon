// SPDX-License-Identifier: Apache-2.0

package symbolon

import "context"

const cfgSubjectStore = "Store.Subject"

// PurgeSubject deletes every credential row of one subject in every org:
// tokens (revoked or not), grant families, auth codes and device grants.
// It is for an account deletion: a host first revokes the subject's tokens
// (RevokeAll), keeps them revoked for its grace period, then purges. A
// purged token verifies as unknown, never as revoked. Purging a subject
// with no rows is not an error. It emits no event: the host removes its
// own rows about the subject in its own transaction.
func (s *Service) PurgeSubject(ctx context.Context, subjectID string) (SubjectPurged, error) {
	st, ok := s.cfg.Store.(SubjectStore)
	if !ok {
		return SubjectPurged{}, invalidConfig(cfgSubjectStore)
	}
	if !s.cfg.ValidateOwner(subjectID) {
		return SubjectPurged{}, invalidField(fieldSubjectID)
	}
	n, err := st.PurgeSubject(ctx, subjectID)
	if err != nil {
		return SubjectPurged{}, s.writeErr(ctx, err)
	}
	return n, nil
}
