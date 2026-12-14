#!/bin/sh
# Publish a release archive's skills/ into the install's skill directory.
#
# Why this exists: the skill directory is resolved from the binary's own
# location (config.SkillDir → <binary dir>/skills unless ARTEX_SKILL_DIR or
# skill_dir says otherwise), and the release archive ships skills/ beside the
# binaries. A systemd deploy installed the three binaries and stopped there, so
# /opt/artex/skills stayed whatever a manual copy last put there: nuclei-scan
# was visible in the database and absent on disk, and the worker answered "the
# nuclei-scan skill isn't available in this environment" while the visibility
# seed said otherwise. The skill body is what carries the scan procedure, so a
# deploy that updates the seed without the body changes nothing an agent can
# follow.
#
# Usage: sync-skills.sh <archive-root> <skill-dir>
#
#   <archive-root>  the unpacked artex-*-linux-amd64/ directory
#   <skill-dir>     the directory the panel reads (normally /opt/artex/skills)
#
# The archive's skills/ is the source of truth for the shipped skills: a skill
# the release no longer carries is removed, so an old body cannot keep running
# after the code that seeded it is gone. Skills an operator added by hand are
# not in the archive and would be removed by a mirroring copy, so the copy is
# staged first and the live directory is only replaced once the staged tree is
# complete; an archive with no skills/ is refused rather than allowed to empty
# the directory.
#
# Ownership: the panel runs as artex and reads the tree; the runner's workspace
# is elsewhere, so this only needs the panel to be able to read what lands here.
# The staged tree is chowned to the live directory's owner when this runs as
# root, because a root-owned copy would be readable but not writable by the
# panel's skill editor.
set -eu

src_root=${1:-}
dst=${2:-}

if [ -z "$src_root" ] || [ -z "$dst" ]; then
    echo "usage: sync-skills.sh <archive-root> <skill-dir>" >&2
    exit 2
fi

src=$src_root/skills
if [ ! -d "$src" ]; then
    # An archive without skills/ is a broken release, not an empty one: refuse
    # instead of deleting every skill the install has.
    echo "sync-skills: $src_root carries no skills/ directory; refusing to replace $dst" >&2
    exit 1
fi

# Nothing in a skill directory is executable, and a shipped skill must carry a
# SKILL.md or the panel silently skips it (loadSkillsConfined skips a directory
# without one). Counting them here makes that skip a deploy-time error.
count=0
for d in "$src"/*/; do
    [ -d "$d" ] || continue
    if [ ! -f "$d/SKILL.md" ]; then
        echo "sync-skills: $(basename "$d") has no SKILL.md; refusing to publish it" >&2
        exit 1
    fi
    count=$((count + 1))
done
if [ "$count" -eq 0 ]; then
    echo "sync-skills: $src holds no skill directories; refusing to replace $dst" >&2
    exit 1
fi

parent=$(dirname "$dst")
mkdir -p "$parent"

# Stage beside the destination so the final move is a rename on one filesystem.
stage=$parent/.skills.new.$$
cleanup() { rm -rf "$stage"; }
trap cleanup EXIT INT TERM

mkdir -p "$stage"
cp -R "$src"/. "$stage"/

# Match the live directory's owner when running as root: the panel edits skills
# through the web UI, and a root-owned tree would make those edits fail.
if [ "$(id -u)" -eq 0 ] && [ -d "$dst" ]; then
    owner=$(stat -c '%u:%g' "$dst" 2>/dev/null || true)
    if [ -n "$owner" ]; then
        chown -R "$owner" "$stage"
    fi
fi
chmod -R u+rwX,go+rX,go-w "$stage"

old=$parent/.skills.old.$$
if [ -d "$dst" ]; then
    mv "$dst" "$old"
fi
if ! mv "$stage" "$dst"; then
    # Put the previous tree back rather than leaving the install with no skills.
    [ -d "$old" ] && mv "$old" "$dst"
    echo "sync-skills: could not move the staged skills into $dst" >&2
    exit 1
fi
rm -rf "$old"

echo "sync-skills: published $count skill(s) to $dst"
