# Daytona sandbox restart resilience

The runner's egress configuration now points to the fastvpnrelay HTTPS proxy by
hostname, not to a container address that changes after a Docker restart. The
hostname is added to each scoped task's Daytona `domainAllowList`; the sandbox
keeps the hostname for TLS certificate verification.

Configure the deployment with:

```dotenv
ARTEX_DAYTONA_EGRESS_PROXY=https://relay.asepharyana.my.id:18443
ARTEX_VPN_RELAY_URL=https://relay.asepharyana.my.id
```

`ARTEX_VPN_RELAY_URL` enables the settings card and rotation API. The proxy URL
is handed to task sandboxes as `HTTP_PROXY`, `HTTPS_PROXY` and `ALL_PROXY`.

The remaining restart guarantees are independent of the egress implementation:

- Tasks paused because Daytona is unavailable persist their pause reason and are
  resumed only after the runner health check succeeds.
- Stale sandboxes are discarded and recreated after Daytona reports the task is
  missing.
- Operator-paused tasks remain paused; only `sandbox_unavailable` pauses are
  eligible for recovery.

Relevant regression tests include `TestDaytonaEgressProxyAddrKeepsHTTPSHostname`,
`TestDaytonaScopeDomainsWithProxyAddsHTTPSProxyHost`,
`TestDaytonaPingChecksEgressProxy`, `TestDaytonaExecResolvesProxyPerExec`,
`TestDaytonaExecReplacesStaleSandbox`, and the pause-recovery tests in
`server/`.
