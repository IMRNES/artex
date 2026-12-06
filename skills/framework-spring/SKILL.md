---
name: framework-spring
description: "Invoke this skill when testing a Java Spring / Spring Boot application: Actuator endpoints (/env, /heapdump, /mappings), Swagger/OpenAPI discovery, SpEL injection, and path traversal."
---

# Spring Boot Security Assessment Playbook

1. **Actuator & API Discovery**: Probe `/actuator`, `/actuator/env`, `/actuator/mappings`, `/actuator/beans`, `/actuator/health`, `/v3/api-docs`, and `/swagger-ui.html` via `dir_scan` / `ffuf`.
2. **Secret Extraction**: Run `secret_scan` on any exposed `/actuator/env` or `/actuator/configprops` output.
3. **Path & Proxy Normalization**: Test semicolon matrix parameters (`;jsessionid=`), `/..;/` traversal, and URL-encoded slashes against Spring Security matchers.
4. **SpEL & Deserialization**: Check error responses and template-evaluated fields with benign arithmetic (`${7*7}`) before reporting.
