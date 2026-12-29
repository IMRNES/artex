---
name: web-ssrf-request-abuse
description: "Invoke this skill for authorized testing of SSRF (internal services, cloud metadata IMDSv1/v2, redirect/DNS rebinding), HTTP request smuggling (CL.TE, TE.CL, H2.CL), web cache poisoning/deception, and host header injection."
---

# SSRF, Request Smuggling & Cache Abuse

Use only on **authorized** targets with strict scope verification. Verify impact with deterministic proof (response diff, OOB callback, or controlled header reflection).

## 1. Server-Side Request Forgery (SSRF)
- **Parameter hotspots**: `url`, `uri`, `dest`, `redirect`, `callback`, `webhook`, `fetch`, `proxy`, `image`, `pdf`, `avatar`, `feed`, `import`.
- **Checks**:
  1. Test OOB DNS/HTTP callback first (proves egress/resolution without touching internal hosts).
  2. Test loopback/metadata safely: `http://127.0.0.1`, `http://[::1]`, `http://169.254.169.254/latest/meta-data/` (check IMDSv2 token requirement).
  3. Test bypasses when filtered: 302 redirect to target, decimal/octal/hex IP, `0.0.0.0`, URL parser mismatch (`@`, `#`, backslash `\`).
- **False-positive gate**: An HTTP timeout or identical generic error is NOT SSRF; require response body difference, status/port timing fingerprint, or OOB callback.

## 2. Host Header Injection
- Send modified `Host` and `X-Forwarded-Host` with a unique canary domain via `repeater_send`.
- Check for canary reflection in:
  - Password reset / invite links (account takeover impact).
  - Absolute redirects (`Location:`) or script/asset `<base>`/`src` URLs.
  - Cache-stored responses (do NOT poison shared production caches).

## 3. HTTP Request Smuggling & Desync
- Use `repeater_send` (raw packet control, exact `Content-Length` / `Transfer-Encoding`).
- Carefully probe CL.TE / TE.CL / TE.TE obfuscations using single-request safe timing or duplicate-header differential checks.
- Stop immediately if any backend instability or cross-user queue contamination occurs.

## 4. Web Cache Poisoning & Deception
- Check cache headers (`X-Cache`, `CF-Cache-Status`, `Age`, `Cache-Control`, `Vary`).
- Test unkeyed headers (`X-Forwarded-Host`, `X-Original-URL`, `X-Rewrite-URL`) with a **unique cache-buster query param** so real users are never affected.
- For Web Cache Deception, request `/account/profile/nonexistent.css` and check if authenticated content is served with a cacheable header (`HIT`/`max-age`).
