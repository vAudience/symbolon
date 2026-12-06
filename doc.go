// SPDX-License-Identifier: Apache-2.0

// Package symbolon issues and verifies scoped access tokens for REST APIs and MCP servers.
//
// A symbolon was a token broken in two; matching the halves proved identity. The same
// idea drives this package: the holder presents the token, the server keeps only a hash
// and checks the presented half against it.
//
// A Service issues, verifies, revokes, rotates and lists tokens over a Store
// (package sqlstore). Package middleware puts it in front of net/http
// handlers. docs/tokens.md is the token format specification.
//
// Status: v0.1, pre-release; the API may change before v1. See docs/SCOPE.md.
package symbolon
