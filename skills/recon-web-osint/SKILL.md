---
name: recon-web-osint
description: "Invoke this skill at the start of an authorized web/external assessment for fast batched reconnaissance using multi_tool_call (port_scan, dns_lookup, tls_inspect, waf_detect, fingerprint, dir_scan), dangling CNAME / subdomain takeover checks, vhost discovery, and JS endpoint/secret mining."
---

# Fast Batched Web & External Recon

Maximize coverage in minimal turns by batching independent calls with `multi_tool_call` inside the task sandbox.

## 1. Turn-1 Batched Baseline
Run independent host probes together in **one** `multi_tool_call`:
- `port_scan` (`ports: "top100"`)
- `dns_lookup` (`host: <target>`)
- `tls_inspect` (`host: <target>`, `port: 443`)
- `waf_detect` (`url: https://<target>`)
- `fingerprint` (`url: https://<target>`)

Record discovered ports, tech stack, WAF, SANs, and CNAMEs immediately with `insert_assets` / `record_fact`.

## 2. Surface Expansion
- **Subdomain takeover**: check every dangling CNAME returned by `dns_lookup` against known unclaimed cloud/SaaS fingerprints (S3, GitHub Pages, Azure, Heroku, Fastly, Netlify).
- **TLS SANs**: feed newly discovered internal/staging hostnames from `tls_inspect` back into scope check + `insert_assets`.
- **Content discovery**: run `dir_scan` (or `ffuf` via `Bash`) on live HTTP/HTTPS services; tailor extensions from `fingerprint` output (`php`, `jsp`, `aspx`, `json`, `bak`).
- **JS & API mining**: fetch entry HTML and linked JS bundles to extract `/api/` routes, GraphQL endpoints, hidden admin paths, and hardcoded client keys (pair with `api-recon`).

## 3. Escalate to Focused Skills
Once tech/vulnerabilities emerge, load the matching skill:
- Injection signals → `web-injection`
- URL/webhook/proxy params → `web-ssrf-request-abuse`
- Login/JWT/OAuth → `web-auth-session`
- Reflection/CORS/SPA → `web-xss-client-side`
- Upload/download/serialized blobs → `web-file-upload-traversal`
- REST/GraphQL/BOLA → `api-security`
