---
name: framework-laravel
description: "Invoke this skill when testing a Laravel / PHP application: .env and APP_KEY exposure, Ignition/Telescope/Horizon debug endpoints, mass assignment, and signed URL/cookie issues."
---

# Laravel Security Assessment Playbook

1. **Debug & Config Exposure**: Check `/.env`, `/_ignition/health-check`, `/telescope`, `/horizon`, and `/storage/logs/laravel.log` using `dir_scan` and `secret_scan`.
2. **APP_KEY & Session/Cookie**: If `APP_KEY` or `laravel_session` is exposed, verify whether encrypted cookies or signed URLs can be forged; never run destructive payloads.
3. **Mass Assignment & Validation**: Test JSON/form endpoints for unexpected fillable fields (`is_admin`, `role_id`, `email_verified_at`) using `repeater_send`.
4. **SQLi & File Handling**: Audit raw query parameters and storage upload/download paths for traversal or SQL injection.
