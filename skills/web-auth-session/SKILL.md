---
name: web-auth-session
description: "Invoke this skill for authorized testing of authentication and session security: OAuth2/OIDC (redirect_uri, state/CSRF, PKCE, token leakage), JWT (alg:none, kid/jku/x5u, key confusion), SAML, MFA bypass, session fixation, and password reset poisoning."
---

# Authentication, OAuth2/OIDC, JWT & Session Security

Test authentication boundaries with two distinct accounts/roles where available. Never brute-force or lock out real user accounts.

## 1. JWT Security
- Decode header & payload (`jwt_inspect` or Python `base64`).
- Check:
  1. `alg: "none"` (and case variants `None`/`nOnE`) with stripped signature.
  2. Algorithm confusion (`RS256` → `HS256` signed with the server's public key/JWKS).
  3. Header injection: `kid` path traversal/SQLi, untrusted `jku` / `x5u` / embedded `jwk`.
  4. Weak HMAC secret (offline check only), missing `exp`/`aud`/`iss` validation, privilege claim tampering (`role`, `isAdmin`, `sub`).

## 2. OAuth2 / OIDC
- Check `redirect_uri` validation: exact match vs prefix/suffix/subdomain/open-redirect chaining.
- Check `state` parameter: missing, static, reusable, or unbound to session (Login CSRF / account linking).
- Check token leakage via `Referer`, URL fragments (`response_type=token`), or postMessage.
- Verify PKCE (`code_challenge`) enforcement on public clients and authorization code single-use.

## 3. Session & Cookie Security
- Inspect `Set-Cookie`: `HttpOnly`, `Secure`, `SameSite`, scope (`Domain`/`Path`), entropy.
- Check session fixation (ID unchanged before vs after login) and server-side invalidation on logout/password change.

## 4. Password Reset & MFA Flows
- Test reset token predictability, reuse after password change, expiration, and Host header poisoning.
- Test MFA step-skip (direct navigation to post-MFA endpoint), response tampering (only if server-side unverified), and rate-limit enforcement on OTPs using a single test account.
