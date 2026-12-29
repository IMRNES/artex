---
name: web-file-upload-traversal
description: "Invoke this skill for authorized testing of path traversal, LFI/RFI, Zip Slip, unrestricted file upload (MIME/extension bypass, polyglots, SVG XSS), and insecure deserialization (Java/PHP/Python/.NET)."
---

# File Handling, Path Traversal & Deserialization

Use non-destructive proofs only: read benign system identifiers (e.g. `/etc/hostname` or `/etc/os-release`), never overwrite existing application files or leave webshells behind without cleanup.

## 1. Path Traversal / LFI / RFI
- **Hotspots**: `file`, `path`, `page`, `template`, `doc`, `download`, `export`, `include`, `lang`, `theme`, `img`.
- **Probes**: `../../../etc/hostname`, URL-encoded (`%2e%2e%2f`), double-encoded (`%252e%252e%252f`), mixed slashes (`..\`), null byte (legacy).
- **Proof**: Return actual file content matching expected format (e.g. `root:x:0:0` or hostname), not a generic 200 error page.

## 2. Unrestricted File Upload
- Check upload validation layers:
  1. Client-side JS vs server-side enforcement.
  2. Extension allowlist/denylist bypass (`.php5`, `.phtml`, `.jsp`, `.jspx`, double extension `.jpg.php`, trailing dot/space, case variation).
  3. `Content-Type` spoofing and magic-byte polyglot headers (`GIF89a;`).
  4. Stored XSS via `.svg` / `.html` served inline with attacker-controlled `Content-Type`.
  5. Path traversal in `filename` (`../../static/poc.txt`) and archive extraction (Zip Slip).
- Verify whether the uploaded file is actually accessible and executed/rendered inline (with `Content-Disposition` check).

## 3. Insecure Deserialization
- **Fingerprints**:
  - Java: `rO0AB` (Base64), `aced0005` (hex), ViewState, `Content-Type: application/x-java-serialized-object`.
  - PHP: `O:4:"User":...` serialized objects in cookies/params.
  - Python: `gASV...` / `\x80\x04` (pickle).
  - .NET: `__VIEWSTATE` (check MAC disabled), `TypeNameHandling`.
- Confirm safely using benign type/gadget error responses or OOB DNS callback before attempting deeper proof.
