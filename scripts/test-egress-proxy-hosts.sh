#!/usr/bin/env bash
# Tests scripts/egress-proxy-hosts.sh against a fake /etc/hosts.
#
# The bug this guards: the entry lookup compared awk field $3 to the whole
# marker "# artex-egress-proxy", which never matched, so every interval looked
# like a change and rewrote /etc/hosts even when the address was unchanged.
#
# Run under the interpreter the unit actually uses. The unit has no
# `ExecStart=/bin/bash`, so the shebang decides, and that is /bin/sh.
set -euo pipefail

script="$(cd "$(dirname "$0")" && pwd)/egress-proxy-hosts.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

fail=0

# One pass of the real script: docker is stubbed to report $1 (or fail when it
# is empty), /etc/hosts is a copy, and the loop runs once instead of forever.
run_case() {
  local name="$1" hosts="$2" ip="$3" want="$4"
  printf '%s\n' "$hosts" > "$tmp/hosts"
  printf '%s\n' "$hosts" > "$tmp/want"

  mkdir -p "$tmp/bin"
  if [ -n "$ip" ]; then
    printf '#!/bin/sh\necho "%s"\n' "$ip" > "$tmp/bin/docker"
  else
    printf '#!/bin/sh\nexit 1\n' > "$tmp/bin/docker"
  fi
  chmod +x "$tmp/bin/docker"

  sed 's#/etc/hosts#'"$tmp"'/hosts#g' "$script" > "$tmp/pass.sh"
  sed -i 's#^while :; do#for _once in 1; do#; s#^    sleep "\$INTERVAL"##' "$tmp/pass.sh"

  PATH="$tmp/bin:$PATH" sh "$tmp/pass.sh" >/dev/null 2>&1 || true

  if [ "$(cat "$tmp/hosts")" = "$want" ]; then
    echo "PASS: $name"
  else
    echo "FAIL: $name"
    printf '  want:\n%s\n' "$want"
    printf '  got:\n%s\n' "$(cat "$tmp/hosts")"
    fail=1
  fi
}

run_case "same address is not rewritten" \
  "127.0.0.1 localhost
192.168.96.7 artex-vpn-proxy # artex-egress-proxy" \
  "192.168.96.7" \
  "127.0.0.1 localhost
192.168.96.7 artex-vpn-proxy # artex-egress-proxy"

run_case "changed address is replaced in place" \
  "127.0.0.1 localhost
192.168.96.7 artex-vpn-proxy # artex-egress-proxy" \
  "192.168.96.9" \
  "127.0.0.1 localhost
192.168.96.9 artex-vpn-proxy # artex-egress-proxy"

run_case "missing container removes the entry" \
  "127.0.0.1 localhost
192.168.96.7 artex-vpn-proxy # artex-egress-proxy" \
  "" \
  "127.0.0.1 localhost"

run_case "no entry and no address is a no-op" \
  "127.0.0.1 localhost" \
  "" \
  "127.0.0.1 localhost"

exit "$fail"
