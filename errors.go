// SPDX-License-Identifier: Apache-2.0

package symbolon

import "errors"

// Sentinel errors. Verify collapses every reason a token is refused into
// ErrInvalid on purpose: the exact reason (unknown id, wrong secret,
// revoked, expired, …) goes to the Observer only, so a host that echoes the
// error to a client cannot tell an attacker which guess was closer. See
// docs/errors.md for the full table.
var (
	// ErrInvalid: the token is not accepted (malformed, unknown, wrong
	// secret, wrong kind, revoked, expired, subject refused).
	ErrInvalid = errors.New("symbolon: token invalid")
	// ErrUnavailable: the store could not answer. Verify never
	// authenticates when it sees this (fail closed).
	ErrUnavailable = errors.New("symbolon: token store unavailable")
	// ErrNotFound: no such token in the caller's org (and subject, when
	// given). Another org's token is reported the same way.
	ErrNotFound = errors.New("symbolon: token not found")
	// ErrRevoked: a management call (Rotate) on a token that is already
	// revoked or expired.
	ErrRevoked = errors.New("symbolon: token revoked or expired")
	// ErrInvalidRequest: an Issue, Rotate, Revoke or List request breaks a
	// rule (unknown kind or scope, bad owner, name, lifetime, metadata).
	ErrInvalidRequest = errors.New("symbolon: invalid request")
	// ErrInvalidConfig: New was given a configuration that cannot work.
	ErrInvalidConfig = errors.New("symbolon: invalid configuration")
	// ErrSchemaOutdated: the database schema is older than this library
	// needs; run sqlstore.Migrate.
	ErrSchemaOutdated = errors.New("symbolon: database schema outdated")
	// ErrKindNotConfigured: Rotate on a token whose kind is no longer in
	// Config.Kinds. The request was fine; the host's configuration no
	// longer issues that kind, so it is not renewed.
	ErrKindNotConfigured = errors.New("symbolon: token kind no longer configured")
	// ErrDuplicateID: a store refused an insert because the id exists.
	// Issue retries with a fresh id; callers never see it.
	ErrDuplicateID = errors.New("symbolon: duplicate token id")

	// Device flow (RFC 8628). PollDevice returns these; each maps to the
	// RFC error of the same name (docs/device.md).

	// ErrAuthorizationPending: nobody has approved or denied the grant
	// yet. Poll again after the interval.
	ErrAuthorizationPending = errors.New("symbolon: authorization pending")
	// ErrSlowDown: the device polled before its interval passed. The
	// interval grew by DeviceSlowDownStep.
	ErrSlowDown = errors.New("symbolon: slow down")
	// ErrExpiredToken: the grant expired before it was exchanged. Start
	// again.
	ErrExpiredToken = errors.New("symbolon: device code expired")
	// ErrAccessDenied: the user denied the grant.
	ErrAccessDenied = errors.New("symbolon: access denied")
	// ErrInvalidGrant: the device code, authorization code or refresh
	// token is malformed, unknown, wrong, expired, bound to another client
	// or redirect URI, or was already used. A replay gets this, never a
	// second token.
	ErrInvalidGrant = errors.New("symbolon: invalid grant")
	// ErrTooManyPending: StartDevice found DeviceConfig.MaxPending pending
	// grants. Retry later.
	ErrTooManyPending = errors.New("symbolon: too many pending device grants")

	// Authorization code grant (OAuth 2.1, docs/oauth.md).

	// ErrInvalidScope: a refresh asked for scopes the grant does not hold.
	ErrInvalidScope = errors.New("symbolon: scope beyond the grant")
	// ErrTooManyGrants: the subject already holds
	// OAuthConfig.MaxFamiliesPerSubject live grants. The code is not
	// consumed; the subject revokes a grant and authorizes again.
	ErrTooManyGrants = errors.New("symbolon: too many grants")
)

// RequestError says which request field broke a rule. It wraps
// ErrInvalidRequest, so errors.Is(err, ErrInvalidRequest) holds. Field is a
// fixed field name, never input.
type RequestError struct {
	Field string
}

func (e *RequestError) Error() string { return ErrInvalidRequest.Error() + ": " + e.Field }

// Unwrap makes errors.Is(err, ErrInvalidRequest) true.
func (e *RequestError) Unwrap() error { return ErrInvalidRequest }

func invalidField(field string) error { return &RequestError{Field: field} }

// ConfigError says which Config field is unusable. It wraps
// ErrInvalidConfig.
type ConfigError struct {
	Field string
}

func (e *ConfigError) Error() string { return ErrInvalidConfig.Error() + ": " + e.Field }

// Unwrap makes errors.Is(err, ErrInvalidConfig) true.
func (e *ConfigError) Unwrap() error { return ErrInvalidConfig }

func invalidConfig(field string) error { return &ConfigError{Field: field} }
