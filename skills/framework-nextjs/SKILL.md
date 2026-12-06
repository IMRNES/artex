---
name: framework-nextjs
description: "Invoke this skill when testing a Next.js / React SSR application: middleware auth bypass, Server Actions authorization, _next/image SSRF, __NEXT_DATA__ and source map secret leakage, and API route BOLA."
---

# Next.js Security Assessment Playbook

1. **Surface & Build Artifacts**: Inspect `/_next/static/`, `/_next/data/`, and HTML `__NEXT_DATA__` script blocks for exposed internal routes, build IDs, and accidental `NEXT_PUBLIC_` or server secret leakage (`secret_scan`).
2. **Middleware Auth Bypass**: Test header normalization (`x-middleware-subrequest`) and path normalization (`/admin` vs `/%61dmin` or trailing slashes) against protected routes.
3. **Server Actions & API Routes**: Enumerate `/api/*` and `Next-Action` POST handlers; verify session/role checks on every mutation (BOLA/BFLA) with `repeater_send`.
4. **Image Optimization SSRF**: Probe `/_next/image?url=...&w=640&q=75` for unvalidated external/internal URL fetching or SVG XSS.
5. **Verification**: Confirm every finding with raw request/response evidence before calling `report_finding`.
