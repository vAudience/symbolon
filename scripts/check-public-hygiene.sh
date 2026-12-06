#!/usr/bin/env bash
# Purpose: fail when a maintainer-internal file is tracked or staged in this public repo.
# This repo is public; maintainer-internal files belong in the private overlay (.private/).
set -euo pipefail
forbidden='^(CLAUDE(\.local)?\.md|\.claude(/.*)?|\.private(/.*)?|plans(/.*)?|memory(/.*)?|.*\.local\.yaml|\.env(\..*)?)$|(^|/)(CLAUDE\.md|\.claude/)'
hits=$( { git ls-files; git diff --cached --name-only --diff-filter=ACR; } | sort -u | grep -E "$forbidden" || true)
if [[ -n "$hits" ]]; then
  echo "public-hygiene: forbidden files tracked or staged:" >&2
  echo "$hits" >&2
  exit 1
fi
echo "public-hygiene: ok"
