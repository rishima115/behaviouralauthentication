# OWASP ZAP Dynamic Security Testing Guide

Run an automated OWASP ZAP baseline scan against a running local instance:

```bash
# 1. Start the app locally (with DJANGO_DEBUG=true for HTTP loopback)
cd behaviouralauth
python manage.py migrate
python manage.py runserver 127.0.0.1:8000

# 2. Run ZAP baseline scan via Docker
docker run --rm --network host -t ghcr.io/zaproxy/zaproxy:stable \
  zap-baseline.py -t http://127.0.0.1:8000/login/ -r zap_report.html
```

## Key controls verified
- `Content-Security-Policy` blocks inline scripts and external origins.
- `X-Frame-Options: DENY` and `frame-ancestors 'none'` prevent clickjacking.
- `X-Content-Type-Options: nosniff` prevents MIME sniffing.
- `HttpOnly` + `SameSite=Lax` cookies (plus `Secure` and `HSTS` when `DJANGO_DEBUG=false`).
- CSRF tokens enforced on all state-changing routes and JSON APIs.
- Path traversal and CSV formula injection blocked on exports and plot endpoints.

This scan also runs automatically in `.github/workflows/ci.yml` on pushes to `main`.
