#!/usr/bin/env bash
# Purpose: fail when an exported error, a Verify outcome, a configuration or
# option field, or a Go source file's SPDX header is missing from where the
# docs promise it, so the documentation cannot drift from the code silently.
set -euo pipefail

fail=0
# expect <count> <what>: an extraction that finds nothing is itself a
# failure, or a renamed file would turn this script into a silent pass.
expect() {
  if [[ "$1" -eq 0 ]]; then echo "docs-check: found no $2 to check" >&2; fail=1; fi
}
need() { # need <file> <literal> <what>
  if ! grep -qF -- "$2" "$1"; then
    echo "docs-check: $3 \`$2\` is not documented in $1" >&2
    fail=1
  fi
}

# Every sentinel error, in errors.md.
n=0; while read -r name; do need docs/errors.md "$name" "error"; n=$((n + 1)); done < <(
  grep -hoE '^\s+Err[A-Za-z]+\s+=' errors.go sqlstore/*.go | grep -oE 'Err[A-Za-z]+' | sort -u)
expect "$n" "sentinel errors"

# Every Verify outcome value, in errors.md.
n=0; while read -r value; do need docs/errors.md "\`$value\`" "outcome"; n=$((n + 1)); done < <(
  grep -oE 'Outcome[A-Za-z]+\s+Outcome = "[a-z_]+"' principal.go | grep -oE '"[a-z_]+"' | tr -d '"')
expect "$n" "outcomes"

# struct_fields <file> <type>: exported field names of a struct type.
struct_fields() {
  awk -v t="$2" '
    $0 ~ "^type "t" struct" {inside=1; next}
    inside && /^}/ {exit}
    inside && /^\t[A-Z][A-Za-z]* / {print $1}
  ' "$1"
}

n=0; while read -r f; do need README.md "\`$f\`" "symbolon.Config field"; n=$((n + 1)); done < <(struct_fields service.go Config)
expect "$n" "symbolon.Config fields"
n=0; while read -r f; do need docs/middleware.md "\`$f\`" "middleware.Options field"; n=$((n + 1)); done < <(struct_fields middleware/middleware.go Options)
expect "$n" "middleware.Options fields"
n=0; while read -r f; do need docs/storage.md "\`$f\`" "sqlstore.Options field"; n=$((n + 1)); done < <(struct_fields sqlstore/sqlstore.go Options)
expect "$n" "sqlstore.Options fields"

# Every middleware error code, in middleware.md.
n=0; while read -r code; do need docs/middleware.md "$code" "challenge error code"; n=$((n + 1)); done < <(
  grep -oE 'Code[A-Za-z]+\s+= "[a-z_]+"' middleware/middleware.go | grep -oE '"[a-z_]+"' | tr -d '"')
expect "$n" "challenge error codes"

# Every Go file carries the SPDX header (Apache-2.0).
while read -r f; do
  if ! grep -q '^// SPDX-License-Identifier: Apache-2.0$' "$f"; then
    echo "docs-check: $f has no SPDX header" >&2; fail=1
  fi
done < <(git ls-files --cached --others --exclude-standard '*.go')

# Every relative markdown link resolves.
while IFS=: read -r file target; do
  path="${target%%#*}"
  [[ -z "$path" ]] && continue
  if [[ ! -e "$(dirname "$file")/$path" ]]; then
    echo "docs-check: $file links to missing $path" >&2; fail=1
  fi
done < <(git ls-files --cached --others --exclude-standard '*.md' | while read -r md; do
  grep -oE '\]\([^)#:]+(#[^)]*)?\)' "$md" | sed -E 's/^\]\((.*)\)$/\1/' | sed "s|^|$md:|"
done)

if [[ "$fail" -ne 0 ]]; then exit 1; fi
echo "docs-check: ok"
