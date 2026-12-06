---
name: framework-dotnet
description: "Invoke this skill when testing an ASP.NET / .NET / IIS application: trace.axd/elmah.axd exposure, Swagger/OpenAPI routes, JWT/OAuth claims, and path/shortname handling."
---

# ASP.NET / .NET Security Assessment Playbook

1. **Diagnostic & Spec Endpoints**: Check `/trace.axd`, `/elmah.axd`, `/swagger/index.html`, and `/health` via `dir_scan`.
2. **Auth & Claims**: Inspect JWTs with `jwt_inspect`; test role/tenant claim authorization on `/api/*` endpoints.
3. **Path & Header Handling**: Test `X-Original-URL` / `X-Rewrite-URL` and case-insensitive route matching against authorization filters.
4. **ViewState / Deserialization**: Note unencrypted/un-MAC'd `__VIEWSTATE` in legacy WebForms without sending destructive payloads.
