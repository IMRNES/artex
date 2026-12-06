---
name: framework-django
description: "Invoke this skill when testing a Python Django / DRF application: DEBUG=True exposure, /admin/ and /__debug__/, ORM/raw SQL injection, SSTI, and DRF permission/BOLA flaws."
---

# Django Security Assessment Playbook

1. **Debug & Admin Surface**: Check `/admin/`, `/__debug__/`, `/api/`, and trigger benign 404/validation errors to detect `DEBUG=True` settings/traceback leakage.
2. **DRF Permissions & BOLA**: Test Django REST Framework endpoints for missing `IsAuthenticated` / object-level `HasObjectPermission` checks across two test accounts.
3. **Query & Template Injection**: Probe filter/order_by parameters (`?ordering=`) and any user-controlled template rendering with benign markers.
4. **Static/Media Serving**: Verify `/media/` upload handling and Content-Type/CSP headers.
