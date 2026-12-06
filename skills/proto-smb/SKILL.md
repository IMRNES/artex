---
name: proto-smb
description: "Invoke this skill when assessing SMB/CIFS (ports 139/445): SMB signing, null/guest sessions, readable shares, and known SMB service vulnerabilities."
---

# SMB / CIFS Assessment Playbook

1. **Service & Signing Check**: Identify SMB dialect and whether SMB signing is required (`nmap --script smb2-security-mode`).
2. **Share & Null-Session Enum**: Check anonymous/guest access to `IPC$`, `SYSVOL`, `NETLOGON`, or custom shares read-only.
3. **Credentialed Inspection**: If authorized credentials exist, inspect share permissions and sensitive config files with `secret_scan`; never modify production files.
