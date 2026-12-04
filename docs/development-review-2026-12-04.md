# Development review — 2026-12-04

This review covers frontend reliability, dependency maintenance, and persistence
errors in the task-container settings handler. Other backend changes appearing
concurrently in the worktree are outside this review.

## Findings and implemented updates

- CI and `scripts/verify.sh` ran different subsets of the frontend tests. Both
  now use `npm test`, which checks translations and discovers every
  `*.test.mjs` suite under `web/scripts` and `web/src`.
- Several pages bypassed the shared session handling with direct fetches,
  native EventSource connections, or an upload-specific XHR. Requests now use
  `apiFetch`, streams use bearer headers through `openSSE`, and progress uploads
  use `apiUpload` with the shared 401/403 policy. A 401 ends the session; a 403
  preserves it and reports the permission error. Invalid login credentials
  continue to preserve the existing session.
- Dashboard operational status never set its connection indicator to connected.
  Successful responses now update it, failures mark it disconnected, and polling
  pauses in hidden tabs. Late responses cannot update a disposed panel.
- Traffic polling discarded its network Promises, allowing concurrent snapshot
  requests on slow connections. It now shares the pending load and waits for both
  traffic and host snapshots. A regression test executes the real page effect
  with deferred responses, reproduces the original overlap, and verifies cleanup.
- Task assets, task archives, and LLM pool polling now return their load Promises
  to the scheduler rather than discarding them.
- Both HTTP helpers now accept all `HeadersInit` forms, preserve case-insensitive
  overrides, and leave caller-owned collections unchanged. JSON defaults only
  apply to string bodies; multipart requests retain the browser's boundary.
- Settings cards now reject non-success responses before changing configuration
  or reporting success. Gate and container save errors, failed doctrine/plugin
  deletions, and supervisor strategy failures reach the error UI. A failed
  supervisor save preserves the previous selected strategy.
- The task-container settings handler no longer ignores database write failures.
  Each failed write stops processing, logs the driver error on the server, and
  returns HTTP 500 with a generic public message. Closed-database tests reproduce
  the original false HTTP 200 for enable, disable, image, and network changes.
- `npm audit` initially reported 20 vulnerabilities (7 moderate, 11 high,
  2 critical). Compatible updates reduced the report to zero. The unused runtime
  dependency on the shadcn CLI was removed; the CLI remains a development tool.

## Validation

Run `bash scripts/verify.sh --web-only --full` for TypeScript, every frontend
regression suite, translation checks, and the static production build. Run
`cd web && npm audit` to refresh the advisory report; its result is specific to
the lockfile and the advisory database at the time of the command.

The latest frontend verification passed all 272 tests, TypeScript, and the static
production build. The backend error-handling regression and neighboring error
tests passed with:

```bash
go test ./server -run 'Test(ContainerSetReportsDatabaseFailure|SkillEndpointsHideDriverErrors|TargetGatePostureDatabaseFailureIsUnavailable)$' -count=1
```

The upload tests cover progress, multipart headers, 401/403 behavior, network
failure, and cancellation. Stream tests cover reconnects and authorization.
Header regressions cover records, Headers objects, tuple arrays, overrides,
immutability, and multipart requests. Settings tests execute real component
handlers against the HTTP/session helpers and verify failed writes do not
produce success messages or apply invalid configuration.
These checks do not replace an authenticated browser smoke test against a
running backend.

## Next review priorities

1. Audit remaining polling integrations, particularly grouped finding refreshes
   and independently started initial requests. Returning a Promise fixes
   scheduled overlap; it does not automatically serialize every manual reload.
2. Continue reviewing fire-and-forget mutation handlers outside the audited
   settings cards for rejected Promises and misleading success messages.
   Shared session handling now rejects unauthorized requests consistently,
   so callers should own their error feedback.
3. Exercise login expiry, permission denial, uploads, dashboard recovery, and
   update-stream cancellation in an authenticated browser session.
4. Audit configuration reads and multi-field persistence. Task-container reads
   still fall back to defaults on database errors, and multi-field updates use
   separate writes. The write-error fix does not make those updates atomic.
