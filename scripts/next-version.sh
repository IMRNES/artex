#!/usr/bin/env bash
# Compute the next release version from the commits since the last v* tag.
#
#   scripts/next-version.sh [FROM] [TO]
#
# Prints the next tag (vX.Y.Z) on stdout. Exit 3 means there is nothing to
# release: TO is already the commit FROM points at, so a push carried no new
# code (a re-run of a workflow, or a merge that changed nothing).
#
# The kind of bump comes from the commits, not from a human remembering to
# edit a version file, because the version has to be right for pushes nobody
# hand-edited: a merge from the web UI, a dependabot merge, a rebase landing
# several commits at once. Precedence:
#
#   BREAKING CHANGE, or any `type!:` subject   -> major
#   any `feat` / `feat(scope)` subject         -> minor
#   otherwise                                  -> patch
#
# This matches how the CHANGELOG in this repository is already numbered
# (0.5.0 -> 0.5.1 for fixes, -> 0.6.0 for a feature), so an automatic tag never
# contradicts the release history next to it.
set -euo pipefail

FROM=${1:-}
TO=${2:-HEAD}

if [ -z "$FROM" ]; then
  # Newest v* tag reachable from TO. Not `git describe` without --match: the
  # repository carries non-release tags too, and those are not versions.
  FROM=$(git describe --tags --abbrev=0 --match 'v[0-9]*' "$TO" 2>/dev/null || true)
fi

subjects() {
  if [ -n "$FROM" ]; then
    git log --format=%s "$FROM..$TO"
  else
    git log --format=%s "$TO"
  fi
}

# Full messages, for the BREAKING CHANGE footer. A subject-only format cannot
# see it, and the footer is how a breaking change is usually declared.
messages() {
  if [ -n "$FROM" ]; then
    git log --format=%B "$FROM..$TO"
  else
    git log --format=%B "$TO"
  fi
}

if [ -z "$FROM" ]; then
  # Nothing released yet: start the series rather than inventing a major.
  printf 'v0.1.0\n'
  exit 0
fi

if ! git rev-parse --verify --quiet "$FROM" >/dev/null; then
  printf 'unknown revision: %s\n' "$FROM" >&2
  exit 2
fi

log=$(subjects)
if [ -z "$log" ]; then
  exit 3
fi
version=${FROM#v}
case "$version" in
  *[!0-9.]* | "")
    printf 'latest tag is not a version: %s\n' "$FROM" >&2
    exit 2
    ;;
esac
IFS=. read -r major minor patch <<EOF
$version
EOF
: "${patch:=0}"

# Match with a here-string, never `producer | grep -q`. Under `set -o pipefail`
# grep exits on its first match, the producer takes SIGPIPE, and the pipeline
# reports 141 — so the branch is skipped and the change reads as absent. That is
# not theoretical on this repository: over the 440-commit v0.29.9..HEAD range
# the pipe form matched a planted breaking subject only 291-294 times in 300,
# and a missed one ships a breaking change as a minor bump. A here-string is a
# file, so there is no pipe to break; 300/300.
full=$(messages)

if grep -qE '^[A-Za-z]+(\([^)]*\))?!:' <<<"$log"; then
  major=$((major + 1)); minor=0; patch=0
elif grep -qE '^BREAKING[ -]CHANGE:' <<<"$full"; then
  major=$((major + 1)); minor=0; patch=0
elif grep -qiE '^feat(\([^)]*\))?:' <<<"$log"; then
  minor=$((minor + 1)); patch=0
else
  patch=$((patch + 1))
fi

printf 'v%s.%s.%s\n' "$major" "$minor" "$patch"
