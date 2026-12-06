# symbolon

Scoped access tokens for Go services: personal access tokens and a built-in OAuth 2.1 authorization
server that meets the requirements of the current MCP authorization spec, behind **any** OIDC login.

> Status: **pre-release.** No stable API yet. Scope: [`docs/SCOPE.md`](docs/SCOPE.md).

## Why

MCP clients expect OAuth 2.1 with protected-resource metadata, PKCE, resource indicators and client
registration through Client ID Metadata Documents. Many identity providers a self-hoster runs can't do
all of that. symbolon lets a service act as its own authorization server for its API and MCP endpoint,
while users still sign in through whatever OIDC provider they already have, and adds PATs that
secret scanners recognise.

Built for [askur](https://github.com/vaudience/askur), usable by any Go service.

## License

Apache-2.0
