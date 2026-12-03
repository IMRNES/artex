#!/usr/bin/env bash
# Tests for scripts/next-version.sh.
#
# The script derives a release number from commit subjects, so the rules are
# exercised against a throwaway repository rather than asserted in prose: a
# wrong bump either skips numbers or ships a breaking change as a patch, and
# neither is visible until the tag is already published.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
script=$here/next-version.sh
repo=$(mktemp -d)
trap 'rm -rf "$repo"' EXIT

pass=0
fail=0

check() {
  local label=$1 want=$2 got=$3
  if [ "$got" = "$want" ]; then
    printf 'ok   %s\n' "$label"
    pass=$((pass + 1))
  else
    printf 'FAIL %s: want %q, got %q\n' "$label" "$want" "$got" >&2
    fail=$((fail + 1))
  fi
}

cd "$repo"
git init -q
git config user.email test@example.com
git config user.name test
git config commit.gpgsign false

commit() {
  printf '%s\n' "$2" >> "file-$1.txt"
  git add -A
  git commit -q -m "$1"
}

tag() {
  git tag -a "$1" -m "$1"
}

# ── a fix is a patch ───────────────────────────────────────────────────────
commit "feat: start the series" "a"
tag v0.1.0
commit "fix: a bug" "b"
check "fix bumps the patch" "v0.1.1" "$(bash "$script")"
tag v0.1.1

# ── a feature is a minor, and clears the patch ─────────────────────────────
commit "feat(api): a feature" "c"
check "feat bumps the minor and resets the patch" "v0.2.0" "$(bash "$script")"
tag v0.2.0

# ── a scoped fix after a feature is still a patch ──────────────────────────
commit "fix(server): another bug" "d"
check "scoped fix bumps the patch" "v0.2.1" "$(bash "$script")"

# ── breaking changes outrank a feature in the same range ───────────────────
commit "feat: a feature" "e"
commit "refactor!: drop the old endpoint" "f"
check "breaking change bumps the major" "v1.0.0" "$(bash "$script")"

# ── a BREAKING CHANGE footer counts too ────────────────────────────────────
tag v1.0.0
commit "chore: rewrite the scheduler" "g"
git commit -q --amend -m "chore: rewrite the scheduler" -m "BREAKING CHANGE: the queue API changed"
check "BREAKING CHANGE footer bumps the major" "v2.0.0" "$(bash "$script")"

# ── nothing new since the tag: exit 3, no version ──────────────────────────
tag v2.0.0
out=$(bash "$script" 2>/dev/null) && status=0 || status=$?
check "no new commits exits 3" "3" "$status"
check "no new commits prints nothing" "" "$out"

# ── an explicit range is honoured ──────────────────────────────────────────
commit "fix: after the tag" "i"
check "explicit FROM..TO is used" "v2.0.1" "$(bash "$script" v2.0.0 HEAD)"

# ── a repository with no tags starts at 0.1.0 ──────────────────────────────
git checkout -q --orphan fresh
git rm -rq --cached . 2>/dev/null || true
commit "feat: first ever commit" "h"
check "no tags at all starts at v0.1.0" "v0.1.0" "$(bash "$script")"

printf '\n%s passed, %s failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
