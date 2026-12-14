#!/usr/bin/env bash
# Tests scripts/sync-skills.sh, the step a systemd deploy uses to publish the
# release archive's skills/ into the install's skill directory.
#
# The bug this guards: the deploy installed the three binaries and stopped, so
# /opt/artex/skills kept whatever a manual copy last put there. nuclei-scan was
# seeded as visible in the database and absent on disk, and the worker answered
# "the nuclei-scan skill isn't available in this environment" while the seed
# said otherwise. The copy now has to be complete, must not be able to empty the
# directory, and must not be skipped silently when the archive is broken.
set -euo pipefail

script="$(cd "$(dirname "$0")" && pwd)/sync-skills.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

fail=0
ok() { printf 'ok   %s\n' "$1"; }
bad() { printf 'FAIL %s\n' "$1"; fail=1; }

# A minimal release archive: an artex-*-linux-amd64/ root with skills/<name>/SKILL.md.
make_release() {
  local root="$1"
  mkdir -p "$root/skills/nuclei-scan" "$root/skills/bbot-recon"
  printf -- '---\nname: nuclei-scan\n---\nscan body\n' >"$root/skills/nuclei-scan/SKILL.md"
  printf -- '---\nname: bbot-recon\n---\nrecon body\n' >"$root/skills/bbot-recon/SKILL.md"
  printf 'reference\n' >"$root/skills/nuclei-scan/reference.md"
}

# 1. A fresh install: the archive's skills land in the destination.
rel="$tmp/rel1"
make_release "$rel"
dst="$tmp/install/skills"
if sh "$script" "$rel" "$dst" >"$tmp/out" 2>&1; then
  if [ -f "$dst/nuclei-scan/SKILL.md" ] && [ -f "$dst/nuclei-scan/reference.md" ] && [ -f "$dst/bbot-recon/SKILL.md" ]; then
    ok "fresh install publishes every skill and its files"
  else
    bad "fresh install is missing skill files: $(ls -R "$dst" 2>&1)"
  fi
  case "$(cat "$tmp/out")" in
    *"published 2 skill(s)"*) ok "fresh install reports the count it published" ;;
    *) bad "fresh install did not report 2 skills: $(cat "$tmp/out")" ;;
  esac
else
  bad "fresh install failed: $(cat "$tmp/out")"
fi

# 2. A skill the release no longer carries is removed, so an old body cannot
#    outlive the code that seeded it.
mkdir -p "$dst/legacy-skill"
printf -- '---\nname: legacy-skill\n---\nold body\n' >"$dst/legacy-skill/SKILL.md"
rel2="$tmp/rel2"
mkdir -p "$rel2/skills/nuclei-scan"
printf -- '---\nname: nuclei-scan\n---\nnew body\n' >"$rel2/skills/nuclei-scan/SKILL.md"
if sh "$script" "$rel2" "$dst" >"$tmp/out" 2>&1; then
  if [ ! -e "$dst/legacy-skill" ]; then
    ok "a skill the release dropped is removed"
  else
    bad "a stale skill survived the copy"
  fi
  if grep -q 'new body' "$dst/nuclei-scan/SKILL.md"; then
    ok "an updated skill body replaces the old one"
  else
    bad "the skill body was not updated: $(cat "$dst/nuclei-scan/SKILL.md" 2>&1)"
  fi
else
  bad "update failed: $(cat "$tmp/out")"
fi

# 3. An archive with no skills/ is refused and the live directory is untouched:
#    a broken release must not empty an install.
before=$(ls "$dst")
rel3="$tmp/rel3"
mkdir -p "$rel3"
if sh "$script" "$rel3" "$dst" >"$tmp/out" 2>&1; then
  bad "an archive without skills/ was accepted"
else
  ok "an archive without skills/ is refused"
fi
if [ "$(ls "$dst")" = "$before" ] && [ -f "$dst/nuclei-scan/SKILL.md" ]; then
  ok "the refusal left the live directory untouched"
else
  bad "the refusal changed the live directory"
fi

# 4. A skill directory without SKILL.md is refused: loadSkillsConfined skips it
#    silently, which is exactly the silent absence this step exists to end.
rel4="$tmp/rel4"
mkdir -p "$rel4/skills/nuclei-scan" "$rel4/skills/broken"
printf -- '---\nname: nuclei-scan\n---\nbody\n' >"$rel4/skills/nuclei-scan/SKILL.md"
printf 'not a skill\n' >"$rel4/skills/broken/readme.txt"
if sh "$script" "$rel4" "$dst" >"$tmp/out" 2>&1; then
  bad "a skill directory without SKILL.md was published"
else
  ok "a skill directory without SKILL.md is refused"
fi

# 5. An empty skills/ is refused rather than replacing the live tree with nothing.
rel5="$tmp/rel5"
mkdir -p "$rel5/skills"
if sh "$script" "$rel5" "$dst" >"$tmp/out" 2>&1; then
  bad "an empty skills/ was accepted"
else
  ok "an empty skills/ is refused"
fi

# 6. A failed move leaves no staging directory behind beside the destination.
leftovers=$(find "$(dirname "$dst")" -maxdepth 1 -name '.skills.*' -print 2>/dev/null | wc -l)
if [ "$leftovers" -eq 0 ]; then
  ok "no staging or backup directory is left beside the destination"
else
  bad "staging leftovers: $(find "$(dirname "$dst")" -maxdepth 1 -name '.skills.*' -print 2>&1)"
fi

# 7. Usage errors are refused.
if sh "$script" >"$tmp/out" 2>&1; then
  bad "missing arguments were accepted"
else
  ok "missing arguments are refused"
fi

if [ "$fail" -ne 0 ]; then
  printf 'sync-skills tests FAILED\n' >&2
  exit 1
fi
printf 'sync-skills tests passed\n'
