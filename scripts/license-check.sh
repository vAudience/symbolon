#!/usr/bin/env bash
# Purpose: fail when any module in either module graph (the library and the
# nested tests/ module) carries a license outside the allowlist. symbolon is
# Apache-2.0 and ships into closed and AGPL hosts alike, so only permissive
# licenses are allowed, even for test-only dependencies.
set -euo pipefail

allowed='Apache-2.0|MIT|BSD-2-Clause|BSD-3-Clause|ISC|MPL-2.0'

# classify prints the SPDX id of a license text, or UNKNOWN.
classify() {
  local f="$1"
  if grep -qE 'GNU (AFFERO |LESSER )?GENERAL PUBLIC LICENSE' "$f"; then echo GPL-family
  elif grep -q 'Apache License' "$f" && grep -q 'Version 2.0' "$f"; then echo Apache-2.0
  elif grep -q 'Mozilla Public License Version 2.0' "$f"; then echo MPL-2.0
  elif grep -q 'Permission is hereby granted, free of charge' "$f"; then echo MIT
  elif grep -q 'Permission to use, copy, modify, and/or distribute' "$f"; then echo ISC
  elif grep -q 'Redistribution and use in source and binary forms' "$f"; then
    if grep -qiE 'neither the name|names of its contributors' "$f"; then echo BSD-3-Clause; else echo BSD-2-Clause; fi
  else echo UNKNOWN
  fi
}

fail=0
checked=0
check_module_graph() {
  local dir="$1"; shift
  while read -r path dir_on_disk; do
    [[ -z "$dir_on_disk" ]] && continue
    case "$path" in github.com/vaudience/symbolon*) continue ;; esac
    lic=""
    for name in LICENSE LICENSE.md LICENSE.txt COPYING LICENCE; do
      if [[ -f "$dir_on_disk/$name" ]]; then lic="$dir_on_disk/$name"; break; fi
    done
    if [[ -z "$lic" ]]; then
      echo "license-check: $path: no license file" >&2; fail=1; continue
    fi
    id=$(classify "$lic")
    if ! [[ "$id" =~ ^($allowed)$ ]]; then
      echo "license-check: $path: $id is not allowed" >&2; fail=1
    fi
    checked=$((checked + 1))
  done < <(cd "$dir" && go list "$@" -deps -test -f '{{with .Module}}{{.Path}} {{.Dir}}{{end}}' ./... | sort -u)
}

check_module_graph .
check_module_graph tests -tags e2e

if [[ "$fail" -ne 0 ]]; then exit 1; fi
echo "license-check: ok ($checked modules)"
