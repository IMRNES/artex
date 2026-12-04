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
# The browser the agent drives, as an MCP service. It is not part of the runner
# topology: the console connects to it over HTTP, which is why it survives
# ARTEX_SANDBOX=required where a stdio browser MCP would be skipped.
CAMOUFOX_IMAGE=ghcr.io/imrnes/artex-camoufox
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
export ARTEX_CAMOUFOX_IMAGE=$CAMOUFOX_IMAGE:$tag
compose pull artex artex-runner camoufox || die "pull failed for $tag"
# The worker and egress-proxy are behind the `build-only` profile, so compose
# will not pull them: the runner names them when it creates a task container,
# and Docker would then fail with "No such image". Pull them by hand.
docker pull "$ARTEX_WORKER_IMAGE" || die "pull failed for $ARTEX_WORKER_IMAGE"
docker pull "$ARTEX_EGRESS_PROXY_IMAGE" || die "pull failed for $ARTEX_EGRESS_PROXY_IMAGE"

say "── up ──"
# The runner is started by name rather than as a dependency of artex: a
# dependency that is unhealthy keeps artex from starting at all, and this way
# the log says which of the two failed.
if ! compose up -d artex-runner camoufox artex; then
  say "up failed; restoring ${prev:-nothing}"
  if [ -n "$prev" ]; then
    ARTEX_RUNNER_IMAGE=$RUNNER_IMAGE:$prev \
    ARTEX_WORKER_IMAGE=$WORKER_IMAGE:$prev \
    ARTEX_EGRESS_PROXY_IMAGE=$EGRESS_IMAGE:$prev \
    ARTEX_CAMOUFOX_IMAGE=$CAMOUFOX_IMAGE:$prev \
    ARTEX_IMAGE_TAG=$prev compose up -d artex-runner camoufox artex || true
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
for repo in "$RUNNER_IMAGE" "$WORKER_IMAGE" "$EGRESS_IMAGE" "$CAMOUFOX_IMAGE"; do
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
