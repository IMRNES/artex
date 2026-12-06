---
name: proto-ssh
description: "Invoke this skill when assessing SSH (port 22): OpenSSH version/banner, supported authentication methods, weak algorithms, and authorized key/credential checks."
---

# SSH Assessment Playbook

1. **Banner & Auth Methods**: Check OpenSSH version and `ssh -o PreferredAuthentications=none` / `nmap --script ssh-auth-methods` to see if password auth is enabled.
2. **Algorithm Audit**: Note deprecated key-exchange, cipher, or MAC algorithms (`ssh2-enum-algos`).
3. **Boundary**: Only test credentials explicitly provided for the engagement; never run noisy brute-force attacks.
