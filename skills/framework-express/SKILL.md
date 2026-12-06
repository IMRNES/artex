---
name: framework-express
description: "Invoke this skill when testing a Node.js / Express application: prototype pollution, NoSQL/SQL injection, JWT weaknesses, path traversal, and mass assignment."
---

# Express / Node.js Security Assessment Playbook

1. **Route & Parameter Discovery**: Enumerate `/api/`, `/graphql`, `/swagger`, and hidden parameters with `ffuf` / `arjun`.
2. **JWT & Session**: Inspect bearer tokens with `jwt_inspect`; test `alg: none`, weak secrets, and missing `exp` enforcement.
3. **NoSQL & Prototype Pollution**: Test JSON body operators (`{"$ne": ""}`) and `__proto__` / `constructor.prototype` keys on merge/update endpoints non-destructively.
4. **Path Traversal & SSRF**: Check file download/render parameters and webhook/fetch URLs with `repeater_send`.
