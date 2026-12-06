// Package symbolon issues and verifies scoped access tokens for REST APIs and MCP servers.
//
// A symbolon was a token broken in two; matching the halves proved identity. The same
// idea drives this package: the holder presents the token, the server keeps only a hash
// and checks the presented half against it.
//
// Status: pre-release, no stable API. See docs/SCOPE.md.
package symbolon
