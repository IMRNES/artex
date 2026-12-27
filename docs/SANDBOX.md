# ARTEX Sandbox MVP (`docker-compose.sandbox.yml`)

The sandbox overlay separates the privileged **panel** (`artex`, holding
PostgreSQL credentials, `jwt.key`, `secret.key`, `config.json`, and LLM keys)
from disposable per-task **worker** containers (`artex-worker:local`).

See the [Landlock guide](LANDLOCK.md) for the worker filesystem policy and its scope.

## Components

1. **`artex` (panel)**: API, UI, DB-only tools (`report_finding`, `insert_assets`,
   `record_fact`). Never mounts `/var/run/docker.sock` and never executes agent
   commands locally when `ARTEX_SANDBOX=required` (default).
2. **`artex-runner` (`:8789` on internal `runner-net`)**: The **only** service
   mounting an engine socket. The host side comes from `ARTEX_DOCKER_SOCK` (default
   `/var/run/docker.sock`, set automatically for rootless Podman), and it is always
   mounted at `/var/run/docker.sock` inside the runner so that path is the only one
   the runner ever dials. Requires `Authorization: Bearer $ARTEX_RUNNER_TOKEN`
   on every endpoint including `GET /v1/health`. Creates and tracks one worker +
   one egress proxy per task by Docker label (`artex.task=<id>`).
3. **`artex-worker-<id>` (`artex-worker:local`)**: Runs as `10001:10001`,
   `--read-only`, `--cap-drop ALL`, `--security-opt no-new-privileges:true`,
   `--pids-limit 512`, `--memory 2g` by default ([configurable](#worker-memory-limits)), `--cpus 2`, bounded `tmpfs` on `/tmp` and
   `/home/exec`, mounted **only** with `/app/data/tasks/<id>:/workspace:rw` (plus
   the panel's skill directory read-only at `/app/skills` when the runner itself
   mounts it there, as the Compose files do, so sandboxed commands read the skills
   the panel lists instead of the copy baked into the image, plus
   optional operator-allowlisted read-only binds strictly under `/mnt/extra/<subpath>`,
   a root-owned prefix on the read-only rootfs outside `/workspace`, when
   `ARTEX_WORKER_EXTRA_BINDS` and `ARTEX_WORKER_EXTRA_BIND_ROOTS` are configured), and
   attached **only** to the per-task `internal: true` network `artex-task-<id>`.
   Task bridges require Docker Engine 28 or later. The runner requests isolated
   IPv4 and IPv6 gateway modes and inhibits the bridge IPv4 address. A daemon
   rejection or a legacy task bridge with missing isolation stops setup. Before
   upgrading, stop existing tasks and detach their containers, then remove the
   old per-task bridges so the runner can recreate them. Workspaces are separate
   from these networks. [Docker Engine 28 release notes](https://docs.docker.com/engine/release-notes/28/)
4. **`artex-egress-<id>` (`artex-egress-proxy:local`)**: Attached to
   `artex-task-<id>` and `egress-net`. **Full-auto mode: the proxy dials every
   target it is asked for unless an explicit operator `deny_rules` entry blocks it.** It no longer enforces the task's domain suffix and
   CIDR allowlists, and no longer blocks RFC1918, loopback, link-local or the
   metadata endpoints (`169.254.169.254`, `fd00:ec2::254`, `168.63.129.16`,
   `100.100.100.200`) on either HTTP/HTTPS CONNECT (`:3128`) or SOCKS5
   (`:1080`). It still resolves the name once and dials only the address it
   resolved, so there is no rebinding window, and it still logs one JSON line per
   connection. `ARTEX_SCOPE_DOMAINS`, `ARTEX_SCOPE_CIDRS` and
   `ARTEX_NEVER_CIDRS` are still passed in — the runner still computes them and
   the Kubernetes and Docker NetworkPolicies still use them — but
   `sandbox.EgressPolicy` does not read them.
   **What still limits a task is the container, not the proxy:** under Docker the
   worker is attached only to the internal `artex-task-<id>` network, so it has
   no route of its own and every connection it makes goes through the proxy
   above — which, in this mode, dials everything not in `deny_rules`. Under Kubernetes the worker's
   NetworkPolicy still admits only its proxy. Daytona has no per-task proxy at
   all (see the backends section below): its `networkAllowList` /
   `domainAllowList` are the only limit, and a task with an empty scope sets
   `networkBlockAll` unless `ARTEX_DAYTONA_ALLOW_OPEN_EMPTY_SCOPE=1`.
   `ARTEX_TASK_DNS` can pin the proxy's resolver. A `deny_rules` list (`exact_domain`,
   `domain_suffix`, `fuzzy_domain`, `exact_ip`, `cidr`) is applied to hosts and
   resolved addresses, so explicit block rules still deny. Logs one JSON line per
   connection to `/app/data/egress-audit/<id>/egress.jsonl` and stdout.

## Running with the sandbox

The runner, worker and proxy are part of `docker-compose.yml` and
`docker-compose.ghcr.yml`. `install.sh` and `update.sh` generate
`ARTEX_RUNNER_TOKEN` and build the three images:

```bash
./install.sh   # first install
./update.sh    # existing checkout
```

Manual, from a source checkout. Put `ARTEX_RUNNER_TOKEN` in `.env` once by pasting what
`openssl rand -hex 32` prints: Compose runs no command it finds in `.env`, and the panel
and the runner refuse to start with a token that holds `$(` or `${`. Then build and start:

```bash
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d
```

From the published images:

```bash
docker compose -f docker-compose.ghcr.yml --profile build-only pull
docker compose -f docker-compose.ghcr.yml up -d
```

`docker-compose.sandbox.yml` is kept as a compatibility overlay; it is no longer
required.

## Backends: docker, kubernetes, daytona

`artex-runner` speaks one `Backend` interface and ships three implementations.
`ARTEX_RUNNER_BACKEND` picks one; it defaults to `docker`.

| backend | isolation | needs on the host |
|---|---|---|
| `docker` | one worker container + one egress proxy container per task | a container runtime socket |
| `kubernetes` | one worker pod + one proxy pod + NetworkPolicy per task | a cluster and a ServiceAccount |
| `daytona` | one Daytona sandbox per task, off-host | an API key and a snapshot |

### Daytona: isolation without a container runtime

The Daytona backend exists so the panel and runner can run on a plain host — a
bare systemd unit, a VM, a small box — and still have agent commands executed
somewhere the agent cannot reach the panel's keys. Nothing privileged is needed
locally: no Docker socket, no root, no cluster.

Set:

```bash
ARTEX_RUNNER_BACKEND=daytona
ARTEX_DAYTONA_API_KEY=...            # required
ARTEX_DAYTONA_SNAPSHOT=artex-worker  # required
ARTEX_DAYTONA_API_URL=https://app.daytona.io/api   # default
ARTEX_DAYTONA_TARGET=                # optional region
```

Sizing and lifetime, all optional:

```bash
ARTEX_DAYTONA_CPU=2
ARTEX_DAYTONA_MEMORY_GIB=4
ARTEX_DAYTONA_DISK_GIB=10
ARTEX_DAYTONA_AUTO_STOP_MINUTES=0        # 0 = never stop on idle
ARTEX_DAYTONA_AUTO_ARCHIVE_MINUTES=0
ARTEX_DAYTONA_AUTO_DELETE_MINUTES=0      # must be 0; anything else is refused
ARTEX_DAYTONA_SYNC_TIMEOUT=5m
ARTEX_DAYTONA_REMOTE_WORKSPACE=/workspace
```

The snapshot must be built from `Dockerfile.worker` and must contain
`/usr/local/bin/artex-exec-wrap`. That wrapper enforces `timeout_ms` and the
process-group kill; a snapshot without it fails every exec, because the runner
invokes it explicitly rather than running argv bare.

**How a task works.** Each task gets one sandbox, named `artex-<task-id>`,
labelled `artex.managed_by=artex-runner` and `artex.task=<id>`. Before a command
runs, the task's workspace on the panel (`/app/data/tasks/<id>`) is pushed into
the sandbox; after the command — including a failed or timed-out one — it is
pulled back. That round trip is what keeps the panel's file tools, uploads,
`ask_operator` screenshots and evidence exports working unchanged: they read the
local tree, and the sandbox is a copy of it.

**Isolation boundary.** The agent runs as the snapshot's non-root user inside a
Daytona sandbox with no route to the panel's filesystem, database or keys. That
is stronger than a bare `systemd` unit running commands as the panel user.

**What is lost versus docker/kubernetes.** The per-task egress proxy does not
exist here. Scope enforcement becomes Daytona's own `networkAllowList` /
`domainAllowList`, which are coarse: no MITM CA, no JSONL audit of every request,
and no traffic fed into the panel's traffic view. A task with an empty scope sets
`networkBlockAll: true`, which is the one place this backend is stricter than the
others: under Docker and Kubernetes the per-task proxy still runs (it just dials
everything in full-auto mode), while here an empty scope with no opt-out blocks
egress outright. Set `ARTEX_DAYTONA_ALLOW_OPEN_EMPTY_SCOPE=1` to opt out, which
is what a full-auto deployment does. If you rely on per-request traffic evidence,
use `docker` or `kubernetes` for that task.

A scope change replaces the sandbox: the allow-list cannot be updated in place,
so reusing it would run the task under the old policy. The runner deletes the old
sandbox and creates a new one before the exec.

**Egress proxy.** `ARTEX_DAYTONA_EGRESS_PROXY` hands every sandbox `HTTP_PROXY` /
`HTTPS_PROXY` / `ALL_PROXY`. An `http://` proxy given by container name is
resolved to its address on every exec (the name survives a restart, the address
does not). An `https://` proxy is different: its certificate is issued for the
hostname, so the name is kept and added to the task's `domainAllowList`
(`daytonaScopeDomainsWithProxy`), letting the sandbox resolve and reach it. With
the fastvpnrelay relay this is `https://relay.asepharyana.my.id:18443`; the
allow-list then also contains `relay.asepharyana.my.id` for every scoped task.

**Recovery.** On startup the runner adopts every sandbox whose labels name this
runner and whose task id is valid, so a restart does not leak sandboxes. A
sandbox that reports no toolbox URL cannot be exec'd into and is deleted instead
of adopted. Because `autoDeleteInterval` is fixed at 0, a stopped sandbox is
deleted by Daytona itself, and the runner drops its entry so the next exec
creates a fresh one.

## Breaking change: `ARTEX_SANDBOX=required` by default

Starting with this release, `ARTEX_SANDBOX` defaults to **`required`**. If
`artex-runner` is unavailable, ARTEX refuses to start new tasks and pauses
running tasks rather than falling back to local execution on the panel.

To opt out explicitly in development (degraded mode — logs a prominent startup
warning banner and records `sandbox=off` in every task event log):

```bash
ARTEX_SANDBOX=off
```

### Tool availability in required mode

Task commands use the tools installed in the worker image. The stock worker
includes Bash, curl, DNS utilities, Git, jq, Nmap, and Python 3.12, plus the
pinned recon toolchain: nuclei with a baked template set, httpx, subfinder,
katana, ffuf, dalfox, sqlmap, naabu, dnsx, tlsx, gau, kiterunner (`kr`), arjun,
graphql-cop, bbot, gitleaks, syft, osv-scanner and semgrep. Every binary is
pinned by version and SHA-256 in [the worker Dockerfile](../Dockerfile.worker)
and checked at build time. The panel and worker have separate package lists in
[the panel Dockerfile](../Dockerfile) and
[the worker Dockerfile](../Dockerfile.worker); a tool available to the panel is
not automatically available to a task. The task egress policy also applies to
any runtime dependency downloads initiated inside the worker, which is why
bbot runs with its dependency installer disabled and its tool tree baked, and
why `semgrep` always scans with the rule set baked at `/opt/semgrep-rules`
instead of fetching it from the public registry.

Scanner output is turned into graph records with `ingest_scan_output` (nmap XML,
nuclei/httpx/naabu/dnsx/tlsx/kiterunner JSONL, ffuf JSON, gau URL lists, arjun
JSON, graphql-cop, gitleaks, syft, osv-scanner and semgrep JSON) or `ingest_bbot`
for bbot's own output, rather than being read into the model as raw text.

Every `ingest_scan_output` call writes a row to `scan_receipts`: the tool, the
format, the target, the output path and its SHA-256, what the ingest produced
(assets, facts, events) and the status — `completed`, `failed` or `skipped`. The
row is opened before the file is read and closed after the assets and facts
land, so a row left in `running` is a scan that started and never reported.
A zero-match scan is a `completed` receipt with zero counts: that is a real
answer, and it is the reason the receipt exists separately from the finding
count. A scanner deliberately not run is recorded with `record_scan_skip` and
its reason (RoE forbids scanning, target is not HTTP, no template applies).

The receipt is what a completion claim is checked against. `prove_goal` and
`goal_met` refuse a claim that the target was assessed while the task has no
`completed` or `skipped` receipt: `command -v nuclei`, a dry run, a timeout and
a missing template all leave no receipt, so none of them reads as coverage. A
`failed` receipt does not satisfy the gate either — a scanner that errored
assessed nothing. `GET /api/tasks/{id}/scan-receipts` returns the same records,
so an operator sees what ran and what was skipped rather than taking the gate's
word for it.

### Android emulator (optional KVM)

The worker has no `/dev/kvm`, so an Android emulator inside it runs in TCG (software): it works, but slowly. With `ARTEX_WORKER_KVM=on` the runner passes `/dev/kvm` into the worker and adds `ARTEX_WORKER_KVM_GID` as a supplementary group (the device is `root:kvm 0660` on the host and the worker runs as uid 10001). The host must expose the device and the worker image must carry the emulator. Off by default: `/dev/kvm` lets the agent create virtual machines, which widens the sandbox.

### Android ADB endpoint (worker and REA MCP)

A task reaches an external Android device only through a runner-configured ADB
server endpoint; the worker has no direct route and no host subnet enters
`task_scope`. Set two runner variables:

- `ARTEX_ADB_ENDPOINTS`: exact `ip:port` entries (optional `tcp:` prefix) for
  the ADB **server** endpoint, for example `172.22.0.1:5037`. The runner gives
  each task egress proxy an exact SOCKS5-only allowance for these entries (never
  a CIDR, never HTTP/HTTPS) and passes the first one to the worker and the REA
  MCP container as `ARTEX_ADB_ENDPOINT`.
- `ARTEX_ADB_SERIAL`: the one device serial exposed to tasks (`adb devices`
  format, for example `emulator-5554`). It is required for the ADB path and is
  enforced by the egress proxy's ADB protocol filter and by the task broker; no
  other device serial on that ADB server is visible or reachable.

When the panel process has both `ARTEX_ADB_ENDPOINTS` and `ARTEX_ADB_SERIAL`
(the compose files pass both to the panel and runner), device-required coverage
cells count toward coverage-mode completion instead of being skipped as
static-only. Keep these variables consistent across the panel, runner and task
environments. This is a configuration check, not a live reachability probe: if
the configured device is unreachable, close the device cells with recorded
outcomes or have an operator waive them.

The worker and REA MCP images install a pinned platform-tools `adb` shim
(`/usr/local/bin/adb`, Linux/amd64) and `artex-adb-broker`. On first use the
shim starts the broker on worker loopback; the real adb client talks to
`ADB_SERVER_SOCKET=tcp:127.0.0.1:5037`. The broker tunnels every connection
through the task SOCKS5 proxy to the exact endpoint, pins the serial, refuses
server-wide commands (`host:kill`, another device transport, `host:forward`),
refuses `reboot` and `tcpip`, and implements `adb forward tcp:<port> ...` as a
loopback listener inside the task container. Frida therefore reaches the device
through `adb forward` (or the REA remote-device tool) without exposing a second
host port. The egress proxy independently parses the ADB control stream on the
allowed endpoint, so a worker process that opens its own SOCKS5 connection still
cannot kill the server, address another device or send unsafe services. The
existing exact-IP allowance, block-rule precedence and `allow_adb`/`deny_adb`
audit decisions are unchanged.

`nmap` on the worker PATH is a TCP connect scan through the task proxy
([cmd/artex-nmap](../cmd/artex-nmap), installed as `/usr/local/bin/nmap`). The
worker has no default route and stock nmap ignores `ALL_PROXY`, so
`/usr/bin/nmap` reports every port of an approved target `filtered
(net-unreach)`. The shim makes one SOCKS5 CONNECT through the task proxy per
target and port, so the proxy's audit log records every connection, and the
target gate is what decides whether the call naming that target was allowed
(the proxy's scope and never-list admit everything in full-auto mode). A port
is `open` only when the proxy made the connection. Every other port is
`inconclusive`, because the proxy answers the same refusal for a name it
cannot resolve, a closed port, a filtered port and an unreachable host alike;
the policy itself no longer refuses an address (full-auto mode, above), so an
out-of-scope or denylisted address is dialled and reads `inconclusive` on the
failed dial like any other. A scan with no usable proxy says so and exits 1.
It takes `-sT -Pn -n -6 -p -oN -oX --open --reason -v -d -T --max-rate
--max-retries --unprivileged` and single IP address or host name targets,
refuses raw SYN, UDP, ICMP and other raw-packet modes, and is bounded to 1024
connections per run, 16 in flight (1 at `-T0` to `-T2`), 10 seconds per
connection and 5 minutes per run. Version detection (`-sV`), default scripts
(`-sC`) and other script options (`--script`) are not supported and are refused
with the list of supported options; OS detection (`-O`) and `-A` are refused as
raw-packet modes. Results of the stock `/usr/bin/nmap` in the worker,
`filtered` or `net-unreach`, are inconclusive, not evidence that a port is
closed or filtered. Without `-p` it scans the 1000 most frequent ports of nmap's
services file. The proxy resolves a host name target, so the `-oX` output of
such a scan has no address and `ingest_scan_output` skips it: scan the address
to ingest the result.

In required mode, a finding retest gets its own worker, egress proxy and
workspace at `tasks/retest-<conversation-id>`. Bash and the confined file tools
share that workspace. The first retest turn inherits the source task's current
operator-approved egress scope through the same scope builder as normal tasks.
Finding evidence, retest notes and conversation approval pins do not grant
egress. A finding without a source task or approved scope can run local commands
in the worker, but its network access remains denied by default. The conversation's
target approval gate still applies.

The worker, proxy and network are removed when the retest finishes, fails or is
cancelled; workspace files and the conversation transcript are retained. A new
retest uses a new workspace. Follow-up discussion of a completed retest and
ordinary standalone chats do not gain sandbox execution context, so they are not
offered Bash, WebFetch or custom command, script and HTTP tools (see #805).
Check the transcript before interpreting **Cannot confirm**: a denied target,
missing worker dependency or unavailable runner still prevents verification.

## Startup permission migration

With a root server and executor privilege dropping enabled, the first start
repairs existing task/session workspace permissions recursively. Successful
directory migrations are recorded in `<data>/.exec-permissions-v1` (root-owned,
0700, outside task archives). Later starts check task/session/run directory
metadata without opening the contents of unchanged, migrated workspaces.

Missing records, a changed executor UID/GID, replaced directories, changed root
permissions or direct additions/removals trigger another migration of that
directory. Archive restores always repair the extracted tree. Records are
published only after successful migration of a stable directory snapshot; an
interrupted pass or additions/removals during the walk are retried. Replacing
the directory during migration fails startup rather than certifying a different tree.
Without a cache (including archive restores), concurrent writes do not add a
new failure condition; ordinary I/O and hard-link errors still fail the repair.

This is a **first-start migration**, not a recurring permission repair. Unlike
previous releases, a restart does not repair files or directories newly created
below an already-migrated root: nested 0600/0700 entries stay that way, and may
be inaccessible to the executor. After an external restore or manual changes **inside** an
existing workspace, remove `<data>/.exec-permissions-v1` while ARTEX is stopped
to force a complete repair at the next start. Preserve file permissions when
copying data. A data directory writable by other users cannot safely hold these
records, so it retains the full startup walk.

Isolation self-tests, key protection and recursive repair's symlink/hard-link
checks remain enabled. Traffic blob permission scanning is unchanged. Startup
logs report reused/migrated directory counts and elapsed permission-setup time.

## Idle sandboxes for paused tasks

The panel checks runner task IDs at startup and every 15 minutes. A paused,
idle sandbox stays warm for 30 minutes from its first idle observation.
Set `ARTEX_PAUSED_SANDBOX_IDLE_WAIT` on the panel to a positive Go duration
such as `45m` or `2h` to change this grace period. Empty, invalid or
non-positive values use 30 minutes. Cleanup happens on the next eligible
sweep and preserves workspace files. Chat activity and successful task
attachment uploads restart the idle period.

The panel records each pending paused cleanup in PostgreSQL. Docker and
Kubernetes check the observed worker generation under the task lock. A
runner that adopts the same container or pod retains its identity. A new
worker gets a fresh grace period and an earlier request cannot delete it.

After an ambiguous response, including HTTP 409 from the runner, the panel
keeps the cleanup pending across restarts. Resume and chat require confirmation
that the previous worker is gone. Adding, editing or waiving a goal and
rerunning one or more intents return HTTP 409 before writing while cleanup
is pending. Retry the request once cleanup is confirmed. The next sweep
can retry the same cleanup without another grace period.

Upgrade both runner and panel to enable paused cleanup. The panel requires
`task_generations` and `inventory_status: complete` from runner health. If
startup discovery fails, health can report a reachable backend with
`inventory_status: incomplete`. Fix backend access and restart the runner
to repeat discovery. An incomplete inventory cannot clear pending records.

The panel retries its one-time startup sweep until it can read the cleanup
records and obtain a healthy inventory. Until then, existing tasks check
only their own record. Later sweeps handle paused tasks only. Terminal and
orphan cleanup retain the startup and task-finish paths, which use task IDs
and do not create paused-cleanup records.

### Rolling back paused cleanup

1. Stop user traffic. Disable automatic restarts and stop every upgraded
   panel so no new sweep can start.
2. Drain any proxy queues to the runner. Stop all upgraded runners and
   verify their processes have exited so no handler can dispatch another
   delete. Wait for pending backend removals to finish. Check for Docker
   containers in the `removing` state or Kubernetes resources with a
   `deletionTimestamp`. A shutdown message alone cannot confirm completion.
3. With both services stopped, verify that this query returns zero.

   ```sql
   SELECT count(*) FROM scheduler_state WHERE starts_with(key, 'sandbox-reap:');
   ```

   If records remain, restart the upgraded runner and panel with user traffic
   still stopped. Let them reconcile the pending removals and repeat the
   shutdown and checks. Never clear the records by hand to force a rollback.
4. Start the previous runner and panel before reopening traffic.

## Security Hardening Notes

### Worker cleanup after execution errors

Command timeout, cancellation or a broken execution stream removes the worker
container that ran the command. The runner also removes it when Docker cannot
confirm that the exec has finished. This terminates detached children and **all
other concurrent commands and background services in that task**. The next exec
recreates the worker; the task's `/workspace` directory survives. Successful
commands keep their worker and may leave intentional background services running.

A command that ends because another command's cleanup removed its worker fails
with `sandbox worker was replaced while the command ran` (HTTP 410 from the
runner). That is not a runner outage: the task is not paused, and the worker is
told that it can run the command again.

Cleanup uses the captured container ID, so a delayed completion cannot remove a
replacement worker or another task's worker. Failed removal returns an error and
keeps the worker tracked for retry. Deleting a task removes its worker before its
proxy and network, including when no application processes remain in the worker.

Run the unit and simulated Engine tests with `go test -race ./sandbox`. On a
dedicated Docker host with the sandbox images built, enable the detached-child
cleanup test with:

```bash
ARTEX_SANDBOX_DOCKER_TEST=1 go test ./sandbox -run TestDockerTimeoutRemovesDetachedChild -v
```

- **Tamper-proof egress audit log**: `artex-egress-<id>` writes JSONL connection logs to a proxy-only bind mount (`/app/data/egress-audit/<id>/egress.jsonl`, mounted at `/audit:rw` inside the proxy) and stdout. The worker container only mounts `/app/data/tasks/<id>:/workspace:rw` and cannot read, truncate, or forge the egress audit log.
- **Worker filesystem policy (Linux Landlock)**. In releases with [#1394](https://github.com/BaaRai/ARTEX/pull/1394), the [worker policy](LANDLOCK.md#what-is-enforced) can restrict filesystem access for commands and their descendants. Mount options and file permissions can further limit access. Keep sensitive data out of worker mounts. [Runner health](LANDLOCK.md#runner-health) cannot confirm isolation for an individual worker. See [policy modes](LANDLOCK.md#modes) for behavior when enforcement is unavailable.
- **Kernel-backed kill-switch (no agent-writable state)**: `artex-worker-<id>` runs `/usr/local/bin/artex-exec-wrap --init` as PID 1 (reaping all orphaned children). On `POST /v1/tasks/{id}/kill`, `artex-runner` executes `/usr/local/bin/artex-exec-wrap --kill-uid 10001` as uid `10001` (preserving `--cap-drop ALL`) scanning `/proc` directly (defeating `setsid`, `nohup`, nested double-forked daemons, `trap '' TERM`, and `/tmp` tampering), verifies zero non-PID-1 uid-10001 processes remain, and falls back to force-removing the worker container if any check fails.
- **Browser & `WebFetch` containment**: In `ARTEX_SANDBOX=required` mode, local stdio MCP servers are skipped on the panel. The browser is therefore not a stdio MCP: it is gomoufox (Camoufox) run as a sidecar inside the panel container by `start.sh`, an HTTP MCP the console reaches at `http://127.0.0.1:9420/mcp` with the `CAMOUFOX_AGENT_TOKEN` bearer. The sidecar binds loopback only, so nothing outside the container can reach it, and the token is the second lock. It ships in the panel image: there is no separate `artex-camoufox` image to build, publish, roll back or prune. HTTP and SSE MCP servers are platform-owned transports and keep working under sandbox; `WebFetch` carries no scope enforcement of its own — it is the governed wrapper (egress noise profile) around Norma's tool, and the target gate decides whether a URL may be reached (full-auto mode allows every address, see component 4 above); and the opt-in panel-hosted shared browser MCP is only attached when `target_gate` is enabled or an explicit egress proxy is configured, with every browser navigation URL gated against the task's target gate (execution containment + target-gated panel fetch/browser; full subresource browser network isolation requires running the shared browser behind `egress-guard` in `EGRESS_MODE=enforce`).

- **No scope drift (`approved_by_operator`)**: Only operator-approved `task_scope` rows (`approved_by_operator = true`, set exclusively via the operator API/UI or `TaskCreateOptions.CompanyIDs`) and operator `task_intercept_rules` are what the target gate treats as already granted for Bash, `WebFetch`, and the shared browser. Agent-added (`add_task_scope`), auto-added (`insert_assets`), and expanded rows are coverage-only (`approved_by_operator = false`). The per-task egress proxy no longer refuses a dial for its address (full-auto mode), so this split governs the gate, not the socket; it is still what makes an unapproved entry leave its target needing approval.

- **Traffic capture chaining (`capture-net`)**: When traffic capture is enabled, `artex-runner` chains the task's egress proxy to the recording proxy on `capture-net` (`ARTEX_CAPTURE_UPSTREAM`, `ARTEX_CAPTURE_TOKEN`), and mounts the recording CA into the worker (`/etc/artex-capture`).

### Worker memory limits

Each Docker worker defaults to **2048 MiB (2 GiB)**. At startup, `artex-runner`
reads `ARTEX_WORKER_MEMORY_MIB` as an integer from **512 to 32768**. An empty
value keeps the default. Invalid values log a warning and fall back to 2048 MiB.

The limit applies when Docker creates the worker. Existing containers keep
their previous limits, even after a runner restart. A replacement worker for
the same task uses the current setting.

Kubernetes uses `ARTEX_KUBE_WORKER_MEMORY_LIMIT` (default `2Gi`). The Docker
egress proxy keeps its 256 MiB limit, and [MCP containers](MCP-CONTAINERS.md)
use the `memory_mib` value from their own profiles.

### Traffic capture of worker commands

With traffic capture on and `ARTEX_CAPTURE_UPSTREAM` set on the runner (the compose files set it to
`artex:8788` and attach the panel to the internal `capture-net`, `ARTEX_CAPTURE_NET`), the HTTP(S)
traffic of a sandboxed worker's commands lands in the traffic store, as a local Bash command's does:

1. The worker's `HTTP_PROXY` / `HTTPS_PROXY` stay `artex-egress-<id>:3128`. The egress proxy checks
   each plain-HTTP request and each `CONNECT` against the task policy (scope, never-list), with the
   same denial and the same audit entry (`http`, `https-connect`) as without capture.
2. An allowed request is handed to the recording proxy at `ARTEX_CAPTURE_UPSTREAM` with the
   `Proxy-Authorization` marker `artex-capture:<direct port>:<capture token>[:<task id>]` (the task id attributes the recorded exchanges; it is not part of the authenticated secret); the recording proxy
   records it (and paces it under the noise profile, as it paces local Bash). The token is a secret
   the recording proxy makes at startup; the panel sends it with each exec request and the runner
   gives it to the task's egress proxy only. The recording proxy opens the chain for a marker with
   that token, on the first request a client connection sends to the proxy itself, and keeps that
   route for the connection: a marker without the token is refused with `407`, and one inside an
   intercepted tunnel or on a later request is ignored.
3. The recording proxy has no destination check, so for a marked connection it never dials a target:
   every upstream connection of that client connection (the `CONNECT` target, a plain-HTTP request,
   a request in the intercepted tunnel that names another host, a WebSocket) goes back to the same
   egress proxy's direct leg on `:3129`, at the peer address of the marked connection. The direct
   leg is the same policy without the chain: it checks, pins and dials the target and logs
   `capture-http` / `capture-https-connect` entries (denials included).

Every connection to a target is therefore still opened by the task's egress proxy under its policy;
a redirect is a new proxy request and is checked again, and a name that rebinds between the two legs
is refused by the direct leg. If the recording proxy cannot be reached, an allowed request fails with
`502` rather than being sent unrecorded.

The panel is not on `egress-net`: every task's proxy is there, with any container an operator
attaches, and the recording proxy (`:8788`) and the panel (`:8787`) would be reachable from all of
them. A task's proxy joins `capture-net` only while it is chained, and the subnet of `capture-net`
is on every proxy's never-list, so no scope lets a worker reach the panel through its proxy. A
deployment that keeps an older compose file still attaches the panel to `egress-net`: take the new
file when upgrading.

The runner writes the recording CA (certificates only; the request is refused otherwise) to
`<audit root>/_capture-ca/<id>/ca.pem` and mounts that directory read-only at `/etc/artex-capture`
in the worker; while capture is on each command gets `SSL_CERT_FILE`, `CURL_CA_BUNDLE`,
`REQUESTS_CA_BUNDLE`, `GIT_SSL_CAINFO` and `NODE_EXTRA_CA_CERTS` pointing at it, in place of the
panel's own CA path. Turning capture on or off recreates the task's egress proxy (not the worker),
and so does a new capture token (a panel restart): until the task's next command recreates it, a
chained proxy that still holds the old token is refused by the recording proxy (`407`, a `502` for
the worker).
With capture off, or `ARTEX_CAPTURE_UPSTREAM` empty, the proxy dials targets directly as before.

Limits: SOCKS5 (`ALL_PROXY`, the `nmap` wrapper) is not recorded, so a connect scan still reports a
port open only when the egress proxy made the connection; a command that bypasses `HTTP(S)_PROXY`,
or uses the direct leg itself, is enforced but not recorded. Chained traffic does not use the
global egress proxy (the egress proxy dials targets, as it always did in sandbox mode). Exchanges
are stored by host like every other capture. This is the Docker backend; the Kubernetes backend
ignores the capture state.

### Operator Scope Writers & Archive Restore Semantics

| Write path | Sets `approved_by_operator` | Notes |
|---|---|---|
| `POST /api/tasks` (`TaskCreateOptions.CompanyIDs`, operator API) | `true` | Operator-selected companies at task creation |
| `POST /api/tasks/{id}/scope` (`AddOperatorScope`) | `true` | Operator API/UI; promotes existing unapproved coverage row if present |
| `POST /api/tasks/{id}/retarget` (`db.RetargetTask`) | `true` | Operator retarget to a newly provisioned target host |
| `add_task_scope` (`AddAgentScope`) | `false` | Agent coverage-only (even if `source="manual"` is passed) |
| `insert_assets` (`AddAutoScope`) | `false` | Auto-discovered coverage-only |
| `spawn_task` (`CompanyScopeByAgent: true`) | `false`; `true` only for a company whose whole inventory the operator approved **and** the calling task is itself operator-approved for | Standing consent inherits only through the caller's trust boundary (#841); a spawn with no task caller (chat session, direct API) stays coverage-only pending operator confirmation (#830) |
| Archive restore (`restoreTaskScopes`) | preserved (`false` if absent) | Post-0023 archives preserve `approved_by_operator`; legacy pre-0023 archives default to `false` (fail-closed — operators must re-approve scope rows before sandbox egress is granted) |

### Target-Gate Approval vs. Worker Egress (MVP Behavior)

In `ARTEX_SANDBOX=required` mode, **target-gate approval only clears the tool-call approval gate.** The tool-call gate is what an approval governs: without a covering approval, a target the agent names is still requested and, if an operator declines, blocked.

The per-task egress proxy no longer refuses a target for its address (full-auto mode — see component 4 above), so an approved Task Scope entry is not what makes the connection succeed. What an approved entry still does is satisfy the target gate, which is why the approval flow is unchanged. A task in Turbo mode accepts target-gate requests automatically (`decided_by: turbo`). The scope is still derived and still reported, but it no longer gates the dial:

- Approving a pending target-gate request via `POST /api/intercept/pending/{id}/decide` or `POST /api/intercept/pending/batch-decide` still includes `sandbox_egress_note` in the JSON response when `ARTEX_SANDBOX=required`.
- The proxy still logs every decision to `/app/data/egress-audit/<id>/egress.jsonl`, and `GET /api/tasks/{id}/egress` still reports the allowlist it was started with, so the derived scope remains visible even though the proxy does not enforce it.

### Reading the Egress View

`GET /api/tasks/{id}/egress` (operator auth) returns what the per-task proxy was started with and what it decided lately: the sandbox mode, the scope as it was handed to `artex-egress-<id>` (`domains` and `cidrs`, derived exactly as the proxy derives them — operator-approved task scope, frozen company grants and operator task allow rules), the count of task allow rules that also grant egress, whether `/app/data/egress-audit/<id>/egress.jsonl` exists (`audit_written`, with `audit_size` and `audit_mtime`), and the most recent decision lines from it (`entries`: task, time, host, port, resolved address, protocol, decision, bytes), with `entries_truncated` when older lines were cut. Degraded reads stay `200`: an audit file that does not exist yet returns `audit_written=false` with no entries, and an unavailable PostgreSQL scope read returns a non-empty `scope_error` instead of failing the request. The task Overview tab renders this in its `Task egress` card.

### Upgrade Notes (Migration `0023`)

- Migration `0023_task_scope_operator_approval.sql` adds `task_scope.approved_by_operator BOOLEAN NOT NULL DEFAULT FALSE` and backfills `approved_by_operator = TRUE` for all existing `source = 'manual'` rows so upgraded operator-scoped tasks retain sandbox egress immediately.
- Goal-derived/agent scopes (`source = 'agent'`, created via `add_task_scope`) and auto-discovered scopes (`source = 'auto'`, created via `insert_assets`) remain `approved_by_operator = FALSE` (coverage-only) and **must be re-approved once via the Task Scope UI (`POST /api/tasks/{id}/scope`)** if sandbox egress is required for those hosts.
