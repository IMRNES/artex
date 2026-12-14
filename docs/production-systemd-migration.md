# Moving the production host from Docker to systemd

This is the cutover for a host that already runs the compose deployment. The
panel, runner and browser move out of containers; Postgres does not have to.

Read the whole page before starting. The cutover has a maintenance window of a
few minutes, and it has one irreversible step (the database dump).

## Why, and what changes

The compose deployment needs a container runtime on the host, and the agent's
isolation comes from per-task worker containers. That is why the image build is
heavy and why every deploy pulls a new image.

The systemd deployment runs two binaries instead: `artex` (the panel) and
`artex-runner` (the sandbox runner). Isolation then has to come from the runner's
backend:

| backend | isolation | host needs |
|---|---|---|
| `docker` | per-task worker container | a container runtime (so this is not a systemd win) |
| `kubernetes` | per-task pod | a cluster |
| `daytona` | per-task Daytona sandbox, off-host | an API key |

**A systemd host that still uses `ARTEX_RUNNER_BACKEND=docker` is not a
migration.** It keeps the container runtime and only moves the panel out of a
container. Choose `daytona` if the point is to drop Docker.

## What does not carry over

Be explicit with whoever operates the host about these before starting:

- **The per-task egress proxy is gone with `daytona`.** Scope becomes Daytona's
  `networkAllowList`/`domainAllowList`. There is no MITM CA, no JSONL audit of
  each request, and nothing feeds the panel's traffic view. The traffic index in
  `data/traffic` stays readable but stops growing.
- **`artex-camoufox` is a service in compose.** Under systemd the browser has to
  run as its own unit (or stay in a container, which defeats the point). The
  `gomoufox` sidecar inside the panel image is the alternative: it is a loopback
  HTTP MCP started by `start.sh` when `CAMOUFOX_AGENT_TOKEN` is set and
  `gomoufox` is on `PATH`.
- **The image's Python tooling is gone.** The panel image installs bbot, impacket
  and playwright into a known location. A binary deployment has whatever the host
  has; anything that relied on the image's toolchain has to be installed on the
  host or into the task image.

## Order of operations

### 1. Prepare, with the old deployment still running

```bash
cd /opt/artex

# The systemd units and the release binaries come from the same commit.
# Download the release archive built by CI, do not compile on the host.
gh release download --pattern 'artex-*-linux-amd64.zip' -D /tmp/rel
unzip -o /tmp/rel/artex-*-linux-amd64.zip -d /tmp/rel/x
```

Check that the archive carries all three binaries. An archive without
`artex-runner` cannot run a task, because `ARTEX_SANDBOX` defaults to `required`:

```bash
ls /tmp/rel/x/artex-*-linux-amd64/{artex,artex-runner,artex-exec-wrap}
```

### 2. Decide the database

Two options, both fine:

- **Keep Postgres in compose.** Leave `postgres` running (`docker compose -f
  docker-compose.deploy.yml up -d postgres`), bind it to loopback, and point the
  panel at it. Least work, one container remains.
- **Move to the host's Postgres.** The host already runs a native cluster. Dump
  from the container and restore into it.

Either way take the dump first, because it is the irreversible step:

```bash
docker exec artex-postgres-1 pg_dump -U artex -Fc artex > /root/artex-$(date +%F).dump
ls -l /root/artex-*.dump   # must be non-empty before going further
```

To use the host cluster:

```bash
sudo -u postgres createuser --pwprompt artex
sudo -u postgres createdb -O artex artex
pg_restore -d artex --no-owner --role=artex /root/artex-$(date +%F).dump
```

### 3. Create the identities

The runner gets its own user. It writes task workspaces and must not read the
panel's keys.

```bash
useradd --system --home /opt/artex --shell /usr/sbin/nologin artex
useradd --system --home /opt/artex --shell /usr/sbin/nologin artex-runner
usermod -aG artex artex-runner        # read the task tree
chown -R artex:artex /opt/artex/data /opt/artex/keys
chown -R artex-runner:artex /opt/artex/data/tasks
```

### 4. Install the binaries and the units

```bash
install -m 0755 /tmp/rel/x/artex-*-linux-amd64/artex          /opt/artex/artex
install -m 0755 /tmp/rel/x/artex-*-linux-amd64/artex-runner   /opt/artex/artex-runner
install -m 0755 /tmp/rel/x/artex-*-linux-amd64/artex-exec-wrap /opt/artex/artex-exec-wrap

install -m 0644 /opt/artex/docs/examples/artex.service        /etc/systemd/system/artex.service
install -m 0644 /opt/artex/docs/examples/artex-runner.service /etc/systemd/system/artex-runner.service
systemctl daemon-reload
```

The archive also carries `skills/` and `scripts/sync-skills.sh`. The panel
resolves its skill directory from the binary's own location
(`config.SkillDir` → `<binary dir>/skills`, unless `ARTEX_SKILL_DIR` or
`skill_dir` says otherwise), so publish them where the panel will read them:

```bash
sh /tmp/rel/x/artex-*-linux-amd64/sync-skills.sh \
   /tmp/rel/x/artex-*-linux-amd64 \
   /opt/artex/skills
```

Skipping this step leaves the binaries current and the skill bodies stale: the
database seeds `nuclei-scan` as visible for worker/pentest/planner, so an agent
tries to load it and finds nothing on disk. `deploy.sh` runs this helper on
every systemd deploy after this cutover, so a manual copy is only needed here.

### 5. Edit `.env`

The panel and the runner both read `/opt/artex/.env`. Changes:

```bash
# The panel now reaches the runner on loopback, not by compose service name.
ARTEX_RUNNER_URL=http://127.0.0.1:8789

# The database, if it moved to the host cluster.
ARTEX_PG_HOST=127.0.0.1
ARTEX_PG_PORT=5432

# The runner's backend. Pick one; see the table above.
ARTEX_RUNNER_BACKEND=daytona
ARTEX_DAYTONA_API_KEY=...
ARTEX_DAYTONA_SNAPSHOT=artex-worker
```

Do not leave `ARTEX_RUNNER_URL=http://artex-runner:8789`: that name resolves only
inside the compose network, and the panel would report the runner unavailable
while refusing every task.

### 6. Cut over

Stop the containers first, so two panels never share a database and two runners
never share a task tree:

```bash
cd /opt/artex
docker compose -f docker-compose.deploy.yml down       # keeps pgdata if postgres stays
systemctl enable --now artex-runner artex
systemctl status artex-runner artex --no-pager
```

Then check the panel actually reached the runner, because a healthy panel that
cannot reach the runner looks fine until someone starts a task:

```bash
journalctl -u artex -n 30 --no-pager | grep -i runner
curl -fsS http://127.0.0.1:8787/api/health | head -c 400
```

The log must say `connected to artex-runner`, not `runner is currently
unavailable`. If it says the latter, the token or the URL is wrong; nothing else
will work until it is fixed.

### 7. Verify

```bash
# The public entry still answers through Caddy.
curl -fsS -o /dev/null -w '%{http_code}\n' https://motherofgod.imrnes.team/

# A task actually runs, which is the only proof the runner works end to end.
# Start one from the UI, then:
journalctl -u artex-runner -n 50 --no-pager
```

## Rollback

The containers are still installed, so going back is:

```bash
systemctl disable --now artex artex-runner
cd /opt/artex && docker compose -f docker-compose.deploy.yml up -d
```

The database dump from step 2 is only needed if step 2 changed the data in a way
the old deployment cannot read. The compose stack and the panel use the same
schema, so a plain restart is normally enough.

## After the cutover

`deploy.sh` and the CI deploy job still pull a GHCR image and run compose. They
have to change before the next deploy, or a push to main will restart the
containers and undo the cutover. Until they are updated, deploy by hand: download
the release archive, `install` the binaries, `systemctl restart artex
artex-runner`.
