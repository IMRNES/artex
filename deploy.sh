#!/usr/bin/env bash
# Deploy ARTEX from the image CI published. Runs on the host, as root.
#
# Invoked only through /usr/local/bin/gh-actions-artex, which is a forced command:
# the CI key cannot run anything else here. Nothing is built on this host — the
# image was compiled and tested in GitHub Actions, and this script only pulls the
# tag that run pushed and restarts one container.
#
#   deploy.sh <commit-sha>     deploy ghcr.io/imrnes/artex:sha-<sha>
#   deploy.sh --rollback       go back to the previously deployed tag
#   deploy.sh --status         print what is deployed now
#
# The compose file is fetched from the same commit, so the topology a deploy
# applies matches the code it ships. The host keeps no checkout of its own.
#
# When $APP/.deploy-mode contains "systemd", this script deploys the release
# archive from GitHub instead of a container image: it downloads the zip CI built
# for the same commit, installs the three binaries and restarts the units. That
# file is the switch the cutover in docs/production-systemd-migration.md sets, so
# a push to main does not drag a migrated host back onto Docker.
set -euo pipefail

APP=/opt/artex
COMPOSE=$APP/docker-compose.deploy.yml
STATE=$APP/.deployed-tag
IMAGE_REPO=ghcr.io/imrnes/artex
# The sandbox topology: the console refuses to run a task without a healthy
# runner (ARTEX_SANDBOX=required), and the runner creates per-task containers
# from the worker and egress-proxy images. All three are built by CI from the
# same commit, so they are pinned by the same tag as the console.
RUNNER_IMAGE=ghcr.io/imrnes/artex-runner
WORKER_IMAGE=ghcr.io/imrnes/artex-worker
EGRESS_IMAGE=ghcr.io/imrnes/artex-egress-proxy
RAW=https://raw.githubusercontent.com/IMRNES/artex
HEALTH=http://127.0.0.1:8787/api/health

say() { printf '%s\n' "$*"; }
die() { printf 'FATAL: %s\n' "$*" >&2; exit 1; }

compose() { docker compose -f "$COMPOSE" --project-directory "$APP" "$@"; }

current_tag() { [ -f "$STATE" ] && cat "$STATE" || echo ""; }

wait_healthy() {
  # The health endpoint, not `docker ps`: a container can be Up while the server
  # inside it is still failing its isolation self-test and will exit.
  for _ in $(seq 1 30); do
    if curl -fsS --max-time 5 "$HEALTH" >/dev/null 2>&1; then return 0; fi
    sleep 2
  done
  return 1
}

[ -f "$APP/.env" ] || die "no $APP/.env"


case "${1:-}" in
  --status)
    say "deployed tag : $(current_tag)"
    say "running image: $(docker inspect -f '{{.Config.Image}}' artex-artex-1 2>/dev/null || echo none)"
    say "previous tag : $(cat "$APP/.previous-tag" 2>/dev/null || echo none)"
    # No compose call here: the file only exists after a deploy, and --status must
    # answer on a host that has never been deployed from an image.
    docker ps --filter name=artex --format 'table {{.Names}}\t{{.Image}}\t{{.Status}}'
    exit 0
    ;;
  --rollback)
    prev=$(cat "$APP/.previous-tag" 2>/dev/null || true)
    [ -n "$prev" ] || die "no previous tag recorded in $APP/.previous-tag"
    say "rolling back to $prev"
    set -- "$prev"
    ;;
  "")
    die "usage: deploy.sh <commit-sha> | --rollback | --status"
    ;;
esac

# Accept either a bare 40-char commit or an already-formed sha-<commit> tag, so a
# human can retry a deploy without knowing which form the workflow sends.
arg=$1
case "$arg" in
  sha-*) tag=$arg; sha=${arg#sha-} ;;
  *)     sha=$arg; tag=sha-$arg ;;
esac
[ ${#sha} -eq 40 ] || die "expected a full 40-character commit sha, got '$arg'"

# The deploy script itself travels with the commit, like the compose file. This
# is not tidiness: the host keeps no checkout, so a script that only exists on
# the box drifts from the code, and the first deploy that needs a new env var
# fails on the host instead of in CI. Re-exec so the rest of this run is the
# fetched version — the same arguments, one process deeper.
self=$(mktemp)
if curl -fsSL --max-time 30 "$RAW/$sha/deploy.sh" -o "$self"; then
  if ! cmp -s "$self" "$0"; then
    say "── script ──"
    say "deploy.sh at $sha differs from the one installed here; updating"
    chmod 0755 "$self"
    mv "$self" "$0"
    exec "$0" "$@"
  fi
  rm -f "$self"
else
  rm -f "$self"
  die "cannot fetch deploy.sh at $sha"
fi

# ── systemd mode ────────────────────────────────────────────────────────────
# A host that has been migrated off Docker says so in .deploy-mode. From then on
# a deploy installs the release archive for this commit and restarts the units.
# Without this branch the compose path below would start containers again and
# undo the cutover, and two panels would share one database.
if [ "$(cat "$APP/.deploy-mode" 2>/dev/null || echo compose)" = "systemd" ]; then
  say "── systemd deploy ──"
  say "commit : $sha"

  # CI builds the archive for this commit and attaches it to the run. The version
  # in the file name is the tag CI cut, which this script does not know, so the
  # asset is found by the run instead of by name. The API is queried directly:
  # `gh run list --commit` answers an empty list for a run that exists.
  #
  # A commit can have more than one Build run: pushing a tag at it starts its
  # own, whose artifacts belong to the tag ref. Choosing by sha alone picked
  # that run and failed with "has no pkg-linux-amd64 artifact" while a run for
  # the branch that does carry it sat beside it. The run is therefore chosen by
  # what this deploy actually needs — a pkg-linux-amd64 artifact — preferring
  # the run for this branch, since a tag-push run deploys the same commit but is
  # not the run the deploy came from.
  command -v gh >/dev/null 2>&1 || die "systemd deploy needs gh on PATH"
  branch=${DEPLOY_BRANCH:-main}
  candidates=$(gh api "repos/IMRNES/artex/actions/runs?head_sha=$sha&per_page=20" \
    --jq '.workflow_runs[] | select(.name == "Build") | "\(.id) \(.head_branch)"' 2>/dev/null || true)
  [ -n "$candidates" ] || die "no Build workflow run found for $sha"

  run_id=
  while read -r id ref; do
    [ -n "${id:-}" ] || continue
    has=$(gh api "repos/IMRNES/artex/actions/runs/$id/artifacts" \
      --jq '[.artifacts[] | select(.name == "pkg-linux-amd64")] | length' 2>/dev/null || echo 0)
    [ "$has" = "0" ] && continue
    if [ -z "$run_id" ] || [ "$ref" = "$branch" ]; then
      run_id=$id
      [ "$ref" = "$branch" ] && break
    fi
  done <<< "$candidates"
  [ -n "$run_id" ] || die "no Build run for $sha carries a pkg-linux-amd64 artifact"

  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  say "run    : $run_id"
  # The artifact zip is fetched through the API and unpacked by hand, because
  # `gh run download` refuses this artifact ("would result in path traversal"):
  # the zip holds a single nested archive, not a directory tree, and gh will not
  # write it. The API returns the same bytes without that check.
  art_id=$(gh api "repos/IMRNES/artex/actions/runs/$run_id/artifacts" \
    --jq '.artifacts[] | select(.name == "pkg-linux-amd64") | .id' 2>/dev/null | head -1)
  [ -n "$art_id" ] || die "run $run_id has no pkg-linux-amd64 artifact"
  gh api "repos/IMRNES/artex/actions/artifacts/$art_id/zip" > "$tmp/art.zip" \
    || die "cannot download pkg-linux-amd64 from run $run_id (is the run finished?)"
  unzip -qo "$tmp/art.zip" -d "$tmp/x" || die "cannot unpack the artifact zip"
  # That zip contains the release zip, which is what carries the binaries.
  zip=$(ls "$tmp"/x/*.zip 2>/dev/null | head -1)
  [ -n "$zip" ] || die "the artifact for run $run_id contains no release zip"
  unzip -qo "$zip" -d "$tmp/y" || die "cannot unpack $zip"

  root=$(ls -d "$tmp"/y/artex-*-linux-amd64 2>/dev/null | head -1)
  [ -n "$root" ] || die "the archive does not contain artex-*-linux-amd64/"
  # An archive without the runner cannot run a task at all (ARTEX_SANDBOX
  # defaults to required), so refuse it before stopping the running panel.
  for bin in artex artex-runner artex-exec-wrap; do
    [ -x "$root/$bin" ] || die "the archive is missing $bin; refusing to deploy it"
  done

  # Install beside the old binaries, then swap: install(1) writes a fresh file
  # rather than truncating a running executable, so the panel keeps running until
  # the restart below.
  say "── install ──"
  for bin in artex artex-runner artex-exec-wrap; do
    install -m 0755 "$root/$bin" "$APP/$bin.new"
    mv -f "$APP/$bin.new" "$APP/$bin"
    say "installed $APP/$bin"
  done

  # The service runs as an unprivileged user (User=artex), and this script runs as
  # root. Any root start of the panel — a manual `artex` invocation to check a
  # version, say — resolves the executor drop (exec-uid defaults to 10001, and a
  # root server can apply it) and then root-owns the key files and every path it
  # prepares under the data directory. The unit's own user can no longer read
  # jwt.key or create a task directory, so the next restart crash-loops with
  # "read jwt key: permission denied" and every agent command fails to make its
  # run directory. The deploy installs the state, so it restores the owner the
  # unit runs as; run-directory entries keep the executor's group (10001) and are
  # left alone. SERVICE_USER is read from the unit rather than assumed.
  SERVICE_USER=$(systemctl show -p User --value artex.service 2>/dev/null || true)
  if [ -n "$SERVICE_USER" ] && [ "$SERVICE_USER" != root ] && id "$SERVICE_USER" >/dev/null 2>&1; then
    for p in "$APP/keys" "$APP/data"; do
      [ -e "$p" ] || continue
      if [ "$(stat -c %U "$p")" != "$SERVICE_USER" ]; then
        chown "$SERVICE_USER:$SERVICE_USER" "$p"
        say "restored owner of $p to $SERVICE_USER"
      fi
    done
    # Only the top two levels: data/tasks/<id>/<run> belongs to the executor
    # group by design, and chowning it would break the run-directory contract.
    for p in "$APP"/keys/* "$APP"/data/*; do
      [ -e "$p" ] || continue
      if [ "$(stat -c %U "$p")" = root ]; then
        chown "$SERVICE_USER:$SERVICE_USER" "$p"
      fi
    done
    # Task and session directories are created by the panel; a root-owned one
    # cannot be written by it, and its run directories must stay group-owned.
    for d in "$APP/data/tasks" "$APP/data/sessions"; do
      [ -d "$d" ] || continue
      find "$d" -mindepth 1 -maxdepth 1 -user root \
        -exec chown "$SERVICE_USER:$SERVICE_USER" {} + 2>/dev/null || true
    done
  fi

  # The archive ships skills/ beside the binaries, and the panel resolves its
  # skill directory from the binary's own location unless ARTEX_SKILL_DIR or
  # skill_dir says otherwise. Installing only the binaries left /opt/artex/skills
  # at whatever a manual copy last put there: nuclei-scan was seeded as visible
  # in the database and absent on disk, so the worker answered "the nuclei-scan
  # skill isn't available in this environment" while the seed said otherwise.
  # The destination follows config.SkillDir's precedence exactly — env, then the
  # config file, then <binary dir>/skills — so the copy lands where the panel
  # actually reads. A skill_dir the operator set is honoured; a copy to the
  # default while the panel reads elsewhere would repeat the same silent gap.
  SKILL_DIR=${ARTEX_SKILL_DIR:-}
  if [ -z "$SKILL_DIR" ]; then
    cfg=${ARTEX_CONFIG:-$APP/config.json}
    [ -f "$cfg" ] || cfg=$APP/config.json
    if [ -f "$cfg" ]; then
      SKILL_DIR=$(sed -n 's/.*"skill_dir"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$cfg" | head -1)
    fi
  fi
  [ -n "$SKILL_DIR" ] || SKILL_DIR=$APP/skills
  helper=
  if [ -x "$root/sync-skills.sh" ]; then
    helper=$root/sync-skills.sh
  elif [ -f "$APP/sync-skills.sh" ]; then
    # A host that has deployed before keeps the helper it unpacked then, so an
    # archive built before this change still publishes instead of failing.
    helper=$APP/sync-skills.sh
  fi
  [ -n "$helper" ] || die "the archive carries skills/ but no sync-skills.sh to publish them; refusing a deploy that would leave $SKILL_DIR stale"
  sh "$helper" "$root" "$SKILL_DIR" || die "publishing $root/skills to $SKILL_DIR failed"
  say "published $root/skills to $SKILL_DIR"

  # Record what was installed, then check it again immediately before the
  # restart. On this host a local hybrid build has rewritten $APP/artex between
  # install and restart, and the deploy then failed with "the panel did not
  # become healthy" — naming a symptom while the cause, a binary that was not
  # the one installed, went unmentioned. The check makes that cause the error.
  installed_sha=$(sha256sum "$APP/artex" | awk '{print $1}')
  say "installed artex sha256 $installed_sha"
  assert_binary_unchanged() {
    local now
    now=$(sha256sum "$APP/artex" | awk '{print $1}')
    if [ "$now" != "$installed_sha" ]; then
      die "another process replaced $APP/artex after this deploy installed it (installed $installed_sha, found $now); something else is building on this host — stop it, then redeploy"
    fi
  }

  # The units travel with the commit, like the compose file does.
  for unit in artex.service artex-runner.service; do
    if curl -fsSL --max-time 30 "$RAW/$sha/docs/examples/$unit" -o "$tmp/$unit"; then
      if ! cmp -s "$tmp/$unit" "/etc/systemd/system/$unit"; then
        install -m 0644 "$tmp/$unit" "/etc/systemd/system/$unit"
        say "updated /etc/systemd/system/$unit"
        systemctl daemon-reload
      fi
    else
      say "WARNING: cannot fetch $unit at $sha; keeping the installed one"
    fi
  done

  say "── restart ──"
  # Before touching the running panel: the binary about to be started must be
  # the one this deploy installed.
  assert_binary_unchanged
  # Stop the panel first so running workers get AbortShutdown cleanly before
  # artex-runner stops (avoiding false AbortSandboxUnavailable task pauses).
  systemctl stop artex || true
  systemctl restart artex-runner || die "artex-runner failed to restart"
  assert_binary_unchanged
  systemctl start artex || die "artex failed to start"
  if wait_healthy; then
    say "healthy"
  else
    journalctl -u artex -n 40 --no-pager || true
    die "the panel did not become healthy after the restart"
  fi
  printf '%s\n' "$tag" > "$APP/.previous-tag"
  printf '%s\n' "$sha" > "$STATE"
  say "deployed $sha (systemd)"
  exit 0
fi

say "── pre-flight ──"
say "commit : $sha"
say "image  : $IMAGE_REPO:$tag"

# The package is private today, so the pull needs a credential on this host.
# Warn rather than fail: the check must not block a deploy once the package is
# public and anonymous pulls work.
if ! grep -qs 'ghcr.io' "${DOCKER_CONFIG:-$HOME/.docker}/config.json"; then
  say "WARNING: no ghcr.io credential in ${DOCKER_CONFIG:-$HOME/.docker}/config.json"
  say "         the pull will fail unless the package is public; run 'docker login ghcr.io'"
fi

# The compose file travels with the commit: a deploy that changes the service
# definition (new volume, new env var) applies it without anyone editing the box.
say "── compose ──"
curl -fsSL --max-time 30 "$RAW/$sha/docker-compose.yml" -o "$COMPOSE.new" \
  || die "cannot fetch docker-compose.yml at $sha"
grep -q "ghcr.io/imrnes/artex" "$COMPOSE.new" \
  || die "the compose file at $sha does not reference $IMAGE_REPO"
mv "$COMPOSE.new" "$COMPOSE"

prev=$(current_tag)
say "previous: ${prev:-none}"

# The runner authenticates the console with a shared secret, and compose treats
# it as required. Generate it once on the host rather than asking anyone to
# invent one: both containers read the same value from the same file, and a
# token that never leaves the box is the point. Only on a real deploy — a
# --status or --rollback must not rewrite .env.
if ! grep -qE '^ARTEX_RUNNER_TOKEN=.+' "$APP/.env"; then
  say "generating ARTEX_RUNNER_TOKEN in $APP/.env"
  printf 'ARTEX_RUNNER_TOKEN=%s\n' "$(head -c 32 /dev/urandom | base64 | tr -d '/+=')" >> "$APP/.env"
fi
# Same for the browser service: the container refuses to bind a non-loopback
# address without a token, and the console sends it as a bearer.
if ! grep -qE '^CAMOUFOX_AGENT_TOKEN=.+' "$APP/.env"; then
  say "generating CAMOUFOX_AGENT_TOKEN in $APP/.env"
  printf 'CAMOUFOX_AGENT_TOKEN=%s\n' "$(head -c 32 /dev/urandom | base64 | tr -d '/+=')" >> "$APP/.env"
fi

say "── pull ──"
# Pull first, so a registry failure leaves the running container untouched.
export ARTEX_IMAGE_TAG=$tag
export ARTEX_RUNNER_IMAGE=$RUNNER_IMAGE:$tag
export ARTEX_WORKER_IMAGE=$WORKER_IMAGE:$tag
export ARTEX_EGRESS_PROXY_IMAGE=$EGRESS_IMAGE:$tag
compose pull artex artex-runner || die "pull failed for $tag"
# The worker and egress-proxy are behind the `build-only` profile, so compose
# will not pull them: the runner names them when it creates a task container,
# and Docker would then fail with "No such image". Pull them by hand.
docker pull "$ARTEX_WORKER_IMAGE" || die "pull failed for $ARTEX_WORKER_IMAGE"
docker pull "$ARTEX_EGRESS_PROXY_IMAGE" || die "pull failed for $ARTEX_EGRESS_PROXY_IMAGE"

say "── up ──"
# Stop the panel first so running workers get AbortShutdown cleanly before
# artex-runner is recreated (avoiding false AbortSandboxUnavailable task pauses).
compose stop artex || true
# The runner is started by name rather than as a dependency of artex: a
# dependency that is unhealthy keeps artex from starting at all, and this way
# the log says which of the two failed.
if ! compose up -d artex-runner artex; then
  say "up failed; restoring ${prev:-nothing}"
  if [ -n "$prev" ]; then
    ARTEX_RUNNER_IMAGE=$RUNNER_IMAGE:$prev \
    ARTEX_WORKER_IMAGE=$WORKER_IMAGE:$prev \
    ARTEX_EGRESS_PROXY_IMAGE=$EGRESS_IMAGE:$prev \
    ARTEX_IMAGE_TAG=$prev compose up -d artex-runner artex || true
  fi
  exit 1
fi

say "── health ──"
if ! wait_healthy; then
  say "the new container never answered $HEALTH"
  docker logs --tail 60 artex-artex-1 2>&1 || true
  if [ -n "$prev" ]; then
    say "rolling back to $prev"
    ARTEX_RUNNER_IMAGE=$RUNNER_IMAGE:$prev \
    ARTEX_WORKER_IMAGE=$WORKER_IMAGE:$prev \
    ARTEX_EGRESS_PROXY_IMAGE=$EGRESS_IMAGE:$prev \
    ARTEX_IMAGE_TAG=$prev compose up -d artex-runner artex || true
    wait_healthy || say "WARNING: the rollback did not answer either"
  fi
  exit 1
fi

# Only after a healthy start is the previous tag demoted, so a failed deploy
# never loses the version that was working.
printf '%s\n' "$prev" > "$APP/.previous-tag"
printf '%s\n' "$tag" > "$STATE"

say "deployed $tag (previous: ${prev:-none})"
say "── prune ──"
# Each image is ~6 GB. Drop every tag for this repository except the one running
# and the one kept for rollback; `docker image prune` alone would not touch these,
# because they are tagged rather than dangling.
keep="$tag"
[ -n "$prev" ] && keep="$keep|$prev"
# The companion images are small, but they accumulate one per deploy just the
# same; the same keep set applies to each repository.
for repo in "$RUNNER_IMAGE" "$WORKER_IMAGE" "$EGRESS_IMAGE"; do
  docker images --format '{{.Repository}}:{{.Tag}}' "$repo" \
    | grep -vE ":(latest|${keep})$" \
    | while read -r ref; do say "removing $ref"; docker rmi "$ref" >/dev/null 2>&1 || true; done || true
done
# `|| true` on the pipeline: grep exits 1 when nothing matches, which is the
# normal case on a first deploy with nothing to prune. Under `set -o pipefail`
# that would fail a deploy that has already succeeded and is serving traffic.
{ docker images --format '{{.Repository}}:{{.Tag}}' "$IMAGE_REPO" \
    | grep -vE ":(latest|${keep})$" \
    | while read -r ref; do
        say "removing $ref"
        docker rmi "$ref" >/dev/null 2>&1 || true
      done
} || true
docker image prune -f >/dev/null 2>&1 || true
compose ps
