---
name: proto-ldap
description: "Invoke this skill when assessing LDAP/LDAPS (ports 389/636) and Active Directory: anonymous bind, baseDN enumeration, TLS/channel binding, and Kerberos surface."
---

# LDAP / Directory Services Assessment Playbook

1. **Bind & Encryption**: Test `tls_inspect` on port 636, check StartTLS on 389, and test whether anonymous bind exposes `namingContexts` or user/group objects.
2. **AD Enumeration**: With authorized credentials, map domain password policy, kerberoastable SPNs, and privileged group memberships read-only.
3. **Evidence**: Record exact baseDN, attributes returned, and binding requirements in `record_fact` / `report_finding`.
