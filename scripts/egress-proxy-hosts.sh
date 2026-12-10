#!/bin/sh
# Keep /etc/hosts pointing at the current address of the egress proxy container.
#
# ARTEX_DAYTONA_EGRESS_PROXY names the proxy (http://artex-vpn-proxy:8888) rather
# than pinning an address, because a container's address changes whenever the
# stack is recreated — including on a host reboot. The runner is a host process,
# so it cannot resolve Docker's names itself; this writes the address into
# /etc/hosts, where the runner's lookup finds it.
#
# Runs as a loop rather than a timer: the address can change at any time (compose
# recreate, VPN restart), and a oneshot+timer pair kept re-arming incorrectly.
# The entry is rewritten only when it changes, so /etc/hosts is not touched every
# interval. If the container has no address, any stale entry is removed so the
# runner reports the proxy as unreachable instead of dialling an address that now
# belongs to something else.
set -u

CONTAINER="${1:-artex-vpn-proxy}"
ENTRY="${2:-artex-vpn-proxy}"
MARK="# artex-egress-proxy"
INTERVAL="${3:-15}"

current() {
    if ! command -v docker >/dev/null 2>&1; then
        return 0
    fi
    docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' "$CONTAINER" 2>/dev/null | awk '{print $1}'
}

apply() {
    ip="$1"
    have=$(awk -v h="$ENTRY" -v m="$MARK" '$2==h && $3==m {print $1}' /etc/hosts 2>/dev/null)
    if [ -z "$ip" ] && [ -z "$have" ]; then
        return 0
    fi
    if [ "$ip" = "$have" ]; then
        return 0
    fi
    tmp=$(mktemp)
    grep -v " $ENTRY $MARK\$" /etc/hosts >"$tmp" 2>/dev/null || true
    if [ -n "$ip" ]; then
        printf '%s %s %s\n' "$ip" "$ENTRY" "$MARK" >>"$tmp"
        echo "[egress-hosts] $ENTRY -> $ip"
    else
        echo "[egress-hosts] $CONTAINER has no address; removed the stale entry" >&2
    fi
    cat "$tmp" >/etc/hosts
    rm -f "$tmp"
}

trap 'exit 0' TERM INT
while :; do
    apply "$(current)"
    sleep "$INTERVAL"
done
