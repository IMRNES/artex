#!/bin/sh
# ARTEX supervisor start script (Linux / macOS / Docker ENTRYPOINT)
#
# Usage:
#   ./start.sh                       run in the foreground (Ctrl-C to stop)
#   nohup ./start.sh >artex.log 2>&1 &   run persistently in the background
#   ./start.sh -addr :9000           extra arguments are passed through to artex as-is
#
# It does exactly one thing: run artex and, once the process exits, decide by exit code whether to relaunch it.
#
#   0      user stopped normally  -> exit the loop
#   other  crash               -> rerun after backoff (1→2→4... up to 60 seconds)
set -u

cd "$(dirname "$0")" || exit 1

BIN=./artex
[ -x "$BIN" ] || { echo "[artex] executable $BIN not found" >&2; exit 1; }

MAX_DELAY=60

child=0
gomoufox_pid=0
stopping=0

# gomoufox MCP sidecar.
#
# The browser the agent drives is an HTTP MCP on loopback, inside this container,
# rather than a stdio process or a second compose service. Two reasons:
#   - ARTEX_SANDBOX=required makes the panel skip local stdio MCP servers, so a
#     stdio browser would leave every task without a browser.
#   - The row the console seeds points at 127.0.0.1:9420, so one image is enough;
#     there is no separate artex-camoufox image to build, publish or roll back.
#
# gomoufox binds loopback only (its HTTP transport hardcodes 127.0.0.1), so the
# token is the second lock rather than the only one: nothing outside this
# container can reach the port. Without the token the sidecar is not started at
# all, because the seeded row carries a bearer that would then never match.
GOMOUFOX_PORT="${CAMOUFOX_AGENT_PORT:-9420}"
GOMOUFOX_SESSIONS="${GOMOUFOX_SESSION_DIR:-/opt/gomoufox/sessions}"
gomoufox_pid=0
if [ -n "${CAMOUFOX_AGENT_TOKEN:-}" ] && command -v gomoufox >/dev/null 2>&1; then
	install -d -m 0700 "$GOMOUFOX_SESSIONS" 2>/dev/null || true
	HOME=/opt/gomoufox XDG_CACHE_HOME=/opt/gomoufox/.cache \
		gomoufox mcp \
		--transport http \
		--port "$GOMOUFOX_PORT" \
		--auth-token "$CAMOUFOX_AGENT_TOKEN" \
		--session-dir "$GOMOUFOX_SESSIONS" \
		--toolset full \
		--allow-localhost \
		--enable-eval \
		--allow-session-proxy &
	gomoufox_pid=$!
	# Wait for the port to answer before artex starts: the console connects to
	# the seeded browser row at startup, and a row that fails to connect is
	# marked unhealthy and the agent loses the browser for that run. gomoufox
	# answers GET with 405, which is enough to prove the listener is up.
	i=0
	while [ "$i" -lt 60 ]; do
		if ! kill -0 "$gomoufox_pid" 2>/dev/null; then
			echo "[artex] gomoufox exited during startup; the browser MCP will be unavailable" >&2
			gomoufox_pid=0
			break
		fi
		if command -v curl >/dev/null 2>&1 &&
			curl -s -o /dev/null --max-time 2 "http://127.0.0.1:${GOMOUFOX_PORT}/mcp"; then
			echo "[artex] gomoufox MCP listening on 127.0.0.1:${GOMOUFOX_PORT}"
			break
		fi
		i=$((i + 1))
		sleep 1
	done
elif [ -n "${CAMOUFOX_AGENT_TOKEN:-}" ]; then
	echo "[artex] gomoufox is not installed; the browser MCP will be unavailable" >&2
fi

# Forward stop signals to artex itself.
#
# Under Docker this is required: docker stop sends SIGTERM only to PID 1 (this script),
# never to the child. Without forwarding, artex never sees the signal and cannot shut down gracefully; after 10 seconds it gets
# hard-killed by SIGKILL and any running task is cut off mid-flight.
forward() {
	stopping=1
	if [ "$child" -ne 0 ]; then
		kill -TERM "$child" 2>/dev/null || true
	fi
	if [ "$gomoufox_pid" -ne 0 ]; then
		kill -TERM "$gomoufox_pid" 2>/dev/null || true
	fi
}
trap forward INT TERM

delay=1
while :; do
	# A stop that arrived after the last check (e.g. during the backoff below) must not start artex again.
	if [ "$stopping" -eq 1 ]; then
		echo "[artex] stopped"
		exit 0
	fi

	"$BIN" "$@" &
	child=$!

	# A signal interrupts wait and makes it return >128. At that point the child is still shutting down gracefully;
	# wait must be called once more to get its real exit code.
	wait "$child"
	code=$?
	if [ "$code" -gt 128 ]; then
		wait "$child"
		code=$?
	fi
	child=0

	if [ "$stopping" -eq 1 ]; then
		echo "[artex] stopped"
		exit 0
	fi

	case "$code" in
		0)
			echo "[artex] exited normally"
			exit 0
			;;
		*)
			echo "[artex] abnormal exit (code=$code), restarting in ${delay}s" >&2
			# Sleep in the background and wait on it: a trap runs only after a foreground command
			# returns, but it interrupts wait at once, and forward() kills the sleep. A stop during
			# the backoff (up to 60 seconds, past docker stop's 10-second grace period) then exits now.
			sleep "$delay" &
			child=$!
			wait "$child"
			child=0
			delay=$((delay * 2))
			[ "$delay" -gt "$MAX_DELAY" ] && delay=$MAX_DELAY
			;;
	esac
done
