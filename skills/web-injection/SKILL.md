---
name: web-injection
description: "Invoke this skill for authorized offensive testing of server-side injection vulnerabilities: SQL injection (error/boolean/time/union/OOB), SSTI (Jinja2/Twig/Freemarker/ERB/Velocity), OS command injection, XXE, and NoSQL injection with non-destructive verification and false-positive elimination."
---

# Server-Side Injection Testing (SQLi, SSTI, CMDi, XXE, NoSQLi)

Under an **authorized** engagement, test user-controlled parameters (query, body, JSON, cookies, headers) for injection flaws using minimum-impact, deterministic proof.

## 1. SQL Injection (SQLi)
- **Entry points**: search/filter/sort/id/pagination params, JSON fields, `X-Forwarded-For`, `User-Agent`, `Referer`.
- **Detection order**:
  1. Syntax probe (`'`, `"`, `\`, `')`) — compare status, length, error strings, SQL stack traces.
  2. Boolean differential (`' AND 1=1-- -` vs `' AND 1=2-- -`) — verify consistent delta across 2 repeats.
  3. Time-based blind (only after boolean fails): `SLEEP(5)`, `pg_sleep(5)`, `WAITFOR DELAY '0:0:5'`. Confirm against baseline RTT.
  4. UNION column count (`ORDER BY` / `UNION SELECT NULL,...`) or error-based extraction (non-destructive version/user only, never dump tables).
- **Tooling**: `repeater_send` for surgical diffing, `Bash` (`sqlmap --batch --level=2 --risk=1 --current-user`) only when authorized and non-destructive.
- **False-positive gate**: WAF 403s, generic 500s on any special char, and jittery latency are NOT SQLi.

## 2. Server-Side Template Injection (SSTI)
- **Polyglot probe**: `${{<%[%'"}}%\.` or distinct math expressions (`{{7*7}}`, `${7*7}`, `<%= 7*7 %>`, `#{7*7}`, `*{7*7}`).
- **Disambiguate engine**: `{{7*'7'}}` → `7777777` (Jinja2) vs `49` (Twig).
- **Proof**: Evaluate a harmless unique arithmetic expression (e.g. `{{1337*7331}}` → `9801547`) and confirm the input is not simply reflected literally.

## 3. OS Command Injection (CMDi)
- **Separators**: `;`, `|`, `||`, `&&`, `` `id` ``, `$(id)`, newline `%0a`.
- **Non-destructive proof**: `echo ARTEX_CMDI_<rand>` or time-delay (`sleep 5`) or OOB callback (DNS/HTTP). Never run destructive commands.

## 4. XML External Entity (XXE)
- Check endpoints accepting `application/xml`, `text/xml`, SOAP, SVG, DOCX/XLSX uploads.
- Test internal entity expansion first, then harmless external entity (`file:///etc/hostname` or OOB DTD) only where authorized.

## 5. NoSQL Injection
- MongoDB/CouchDB: test query-operator injection (`{"$ne": null}`, `{"$gt": ""}`, `username[$ne]=1`) on JSON/form logins and filters.
- Confirm auth bypass or differential data return against a negative control (`{"$eq": "__invalid__"}`).
