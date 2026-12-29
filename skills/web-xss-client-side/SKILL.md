---
name: web-xss-client-side
description: "Invoke this skill for authorized testing of client-side and browser vulnerabilities: reflected/stored/DOM XSS, prototype pollution, postMessage abuse, CORS misconfiguration, CSWSH, clickjacking, and CSRF with live browser verification."
---

# Client-Side & XSS Testing

Verify every client-side finding in a real browser (`pentest-browser`, `playwright-cli`, or `web_screenshot`) where possible — reflected text in JSON or escaped HTML is NOT XSS.

## 1. Reflected, Stored & DOM XSS
- Send a unique harmless canary (`artex<canary>`) to identify reflection context: HTML body, attribute (`"`/`'`), JS string, URL (`javascript:`), or DOM sink (`innerHTML`, `outerHTML`, `document.write`, `eval`, `dangerouslySetInnerHTML`, `location.href`).
- Confirm minimal context-appropriate execution (e.g. `document.domain` proof or attribute break) and check CSP headers (`script-src`, `unsafe-inline`, `nonce`, `strict-dynamic`).

## 2. CORS Misconfiguration
- Send `Origin: https://evil.example` and `Origin: null` via `repeater_send`.
- Flag ONLY when `Access-Control-Allow-Origin` reflects the attacker origin (or `null`) **AND** `Access-Control-Allow-Credentials: true` on an endpoint returning sensitive authenticated data.

## 3. Cross-Site Request Forgery (CSRF)
- Identify state-changing endpoints (POST/PUT/PATCH/DELETE).
- Check anti-CSRF token presence, server-side validation (missing/empty/another user's token), `SameSite` cookie attribute, and `Origin`/`Referer` checks.

## 4. Prototype Pollution & postMessage
- Test query/JSON keys: `__proto__[polluted]=1`, `constructor[prototype][polluted]=1` and verify `({}).polluted` in DOM.
- Audit `window.addEventListener("message", ...)` handlers for missing `event.origin` validation or unsafe sinks.

## 5. Cross-Site WebSocket Hijacking (CSWSH) & Clickjacking
- For WebSockets: test upgrade handshake with `Origin: https://evil.example` using session cookies.
- For Clickjacking: check `X-Frame-Options` and CSP `frame-ancestors` on sensitive authenticated actions (only high-value actions, not static pages).
