---
name: proto-graphql
description: "Invoke this skill when testing a GraphQL endpoint: introspection, field-suggestion leakage, BOLA/IDOR in queries and mutations, batching/alias amplification, and GET CSRF."
---

# GraphQL Security Assessment Playbook

1. **Schema Discovery**: Test full introspection (`__schema`), trimmed introspection, and field-suggestion error messages (`graphql-cop` or `repeater_send`).
2. **Authorization (BOLA/BFLA)**: Test sensitive queries and mutations unauthenticated and across two user roles/tenants.
3. **Transport & Batching**: Check whether mutations execute over `GET` (CSRF) and whether array-batched queries bypass per-operation rate/auth checks.
4. **Depth/Alias Limits**: Note missing query-depth or alias caps without causing denial of service.
