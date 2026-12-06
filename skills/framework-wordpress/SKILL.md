---
name: framework-wordpress
description: "Invoke this skill when testing a WordPress site: REST API user enumeration, xmlrpc.php abuse, plugin/theme vulnerabilities, wp-config backup exposure, and upload permissions."
---

# WordPress Security Assessment Playbook

1. **Non-Intrusive Enumeration**: Check `/wp-json/wp/v2/users`, `/?author=1`, `/wp-login.php`, and `/xmlrpc.php` (`system.listMethods`).
2. **Config & Backup Exposure**: Probe `/wp-config.php.bak`, `/wp-config.php~`, `/wp-content/debug.log`, and directory listing on `/wp-content/uploads/`.
3. **Plugin/Theme CVEs**: Run `nuclei` with WordPress/plugin tags within rate limits; verify any reported CVE with a concrete non-destructive PoC.
