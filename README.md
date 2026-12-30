# BehaviouralAuth — Continuous Behavioural Authentication Platform

A Django-based continuous authentication and session security system that verifies users beyond login using keystroke dynamics and mouse kinematics, combining per-user anomaly detection (**Isolation Forest** + **One-Class SVM**), **AES-256-GCM** encrypted templates, **TOTP step-up MFA**, replay/tampering protection, and a role-based SOC monitoring dashboard.

---

## Architecture

```mermaid
flowchart LR
    B["Browser Collector<br/>(collector.js)"] -->|"15s numeric window<br/>no raw keystrokes"| S["Web Crypto Signer<br/>HMAC-SHA256 + Nonce + CSRF"]
    S -->|"HTTPS POST /api/*"| M["Django Security Stack<br/>CSP · Rate Limit · Replay · HMAC"]
    M --> ML["Dual-Model ML Engine<br/>Isolation Forest + One-Class SVM"]
    M --> C["AES-256-GCM Crypto<br/>HKDF + AAD (user_id)"]
    C --> DB[("SQLite / Optional Firebase<br/>Encrypted Templates & Audit Logs")]
    ML --> P{"Risk Policy<br/>0–100"}
    P -->|"< 45"| OK["Allow Session"]
    P -->|"45–74"| MFA["Step-Up TOTP MFA"]
    P -->|">= 75"| KILL["Terminate Session"]
    DB --> SOC["Security Monitoring Dashboard<br/>(analyst / admin RBAC)"]
```

---

## What Was Fixed & Upgraded

| Area | Original Prototype | Upgraded Implementation |
|------|--------------------|-------------------------|
| **Project wiring** | Folder/module mismatch (`biometric` vs `biometrics`) prevented startup | Fixed `manage.py`, `wsgi.py`, `asgi.py`, `urls.py`, `apps.py`, `settings.py` |
| **Auth & RBAC** | No auth; dropdown let anyone pick `user1`–`user20` | Registration, login, password validators, `user` / `analyst` / `admin` roles |
| **CSRF & Headers** | `@csrf_exempt` on write API; `DEBUG=True`; hardcoded `SECRET_KEY`; `ALLOWED_HOSTS=['*']` | Full CSRF enforcement, env-driven secrets, `DEBUG=False` default, HSTS, strict CSP (`script-src 'self'`), `X-Frame-Options: DENY` |
| **File Exports & Paths** | `f"{user}.csv"` allowed path traversal; raw exports | `Path.resolve().relative_to()` guard, filename sanitization, CSV formula-injection neutralization (`=`, `+`, `-`, `@`) |
| **Firebase Security** | Hardcoded `/etc/secrets/firebase_key.json` crashed on startup; no rules | Optional env-gated sync pushing only ciphertext + strict `firebase.rules.json` |
| **Data Collection** | `keyup` subtracted the *last pressed* key (broken rollover dwell); mixed `Date.now()` vs `event.timeStamp`; dead click arrays; noisy tilt/touch sensors | Fixed `activeKeys` Map by `event.code`, monotonic `performance.now()`, UD flight & DD latency, typing rhythm CV, mouse velocity & straightness ratio, click dwell/interval, uniform 15s windows |
| **Encryption & Privacy** | Plaintext CSV/Firebase storage | **AES-256-GCM** versioned envelopes (`v1:<nonce>:<ct>`) with HKDF-SHA256 & record-specific AAD (`user_id` + `record_uuid` + `mode`); raw keystrokes/passwords rejected; retention purge command + user erasure endpoint |
| **API & Session Attacks** | No rate limits, replay checks, MFA, or lockout | Shared Redis rate limiting (`REDIS_URL`, `LocMemCache` dev fallback), brute-force lockout (5 fails / 15m), DB-backed nonce replay protection, session HMAC-SHA256 transit binding, UA fingerprint binding, idle timeout, auto session termination |
| **ML & Evaluation** | None | Per-user **Isolation Forest** + **One-Class SVM** + robust z-score drift ensemble; offline evaluation script with FAR, FRR, EER, Precision, Recall, F1, ROC-AUC, and plots |
| **Dashboard & CI/CD** | Bare HTML tables; no tests or README | Role-restricted SOC dashboard with live canvas charts, session kill switch, MFA logs, pytest suite, Bandit SAST, GitHub Actions CI, OWASP ZAP guide, Dockerfile & Render blueprint |

---

## Feature Vector (16 Features, 15s Windows)

Unreliable mobile orientation and estimated touch-pressure readings were removed. Every window extracts:

- **Keystroke timing:** `cpm`, `error_rate`, `dwell_avg`, `dwell_std`, `dwell_median`, `flight_avg` (UD), `flight_std`, `flight_median`, `dd_avg` (DD), `rhythm_cv` (inter-key coefficient of variation)
- **Mouse & clicks:** `click_dwell_avg`, `click_interval_avg`, `double_click_count`, `mouse_velocity_avg`, `mouse_velocity_std`, `mouse_straightness` (net displacement ÷ total path length)

> **Privacy note:** `collector.js` tracks `event.code` timestamps in memory only for hold duration and deletes them on `keyup`. Actual typed characters and passwords are never read or transmitted, and the API explicitly rejects forbidden keys (`password`, `raw_keys`, `typed_text`, etc.).

> **Security note:** Trained scikit-learn models are *not* persisted via `pickle`. Only AES-256-GCM encrypted feature matrices are stored in SQLite; models are fitted deterministically and cached in memory by `(user_id, model_version)`.

---

## ML Model Comparison

Generated via `python manage.py evaluate_ml` on a reproducible benchmark (`seed=42`, 12 overlapping typist cohorts, 25 enrollment samples per user, 180 genuine & 180 cross-user impostor test windows):

| Model | FAR | FRR | EER | Precision | Recall | F1 | ROC-AUC |
|-------|-----|-----|-----|-----------|--------|----|---------|
| **Isolation Forest** | 0.2167 | 0.2278 | 0.2222 | 0.7809 | 0.7722 | 0.7765 | 0.8655 |
| **One-Class SVM (RBF)** | 0.1778 | 0.1778 | 0.1778 | 0.8222 | 0.8222 | 0.8222 | 0.9131 |
| **Ensemble (IF + SVM + Drift)** | 0.1611 | 0.1500 | 0.1556 | 0.8407 | 0.8500 | 0.8453 | 0.9143 |

*Plots saved in `ml_artifacts/` and rendered inside the Security Monitoring Dashboard:*
- `roc_comparison.png` — ROC curves & AUC comparison
- `confusion_matrices.png` — Isolation Forest vs One-Class SVM
- `far_frr_eer.png` — FAR/FRR trade-off and EER operating point
- `score_distributions.png` — Genuine vs impostor anomaly distributions

*(**Important:** These baseline numbers are from a **synthetic** benchmark for CI and demo visualization only — do **not** cite them as real-world human authentication accuracy. To evaluate real multi-session user data without session leakage, run:)*
```bash
python manage.py evaluate_ml --csv path/to/real_sessions.csv
```
*(Required CSV columns: `user_id`, `session_id`, plus all 16 feature columns. Earlier sessions enroll; held-out later sessions test genuine and cross-user impostor pairs.)*

---

## Threat Model & Known Limitations

- **Browser-side HMAC is not hardware attestation:** Because the ephemeral per-session signing key is delivered to browser JavaScript, HMAC-SHA256 only provides session binding and casual transit/replay checks. A compromised browser or attacker using DevTools can inspect the key and forge signed payloads. Real defense-in-depth relies on HTTPS/TLS, server-side ML scoring, DB-backed nonces, CSRF, rate limiting, and step-up TOTP MFA.
- **Rate-limiting backend:** Always set `REDIS_URL` in multi-worker production (see `docker-compose.yml` and `render.yaml`). `LocMemCache` is strictly for single-process local development and tests.
- **Clean GitHub packaging:** Never commit `.venv/`, `db.sqlite3`, `.env`, or personal sample CSVs (`biometricdata/`). Run `scripts/make_clean_zip.ps1` to generate a clean uploadable archive.

---

## Local Setup

```bash
python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
# macOS / Linux:
# source .venv/bin/activate

pip install -r behaviouralauth/requirements.txt
copy .env.example .env   # Linux/macOS: cp .env.example .env
```

Set a strong encryption key in `.env`:
```bash
python -c "import base64, secrets; print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())"
```

Run migrations, generate ML plots, seed demo accounts, and start the dev server:
```bash
cd behaviouralauth
python manage.py migrate
python manage.py evaluate_ml
python manage.py seed_demo_data
python manage.py runserver
```

Demo accounts created by `seed_demo_data` (a random password is printed to stdout on creation):
- `alice` — role `user` (enrolled with 10 sample windows)
- `analyst1` — role `analyst` (read-only Security Dashboard)
- `admin1` — role `admin` (full dashboard + session termination)

Data retention cleanup (schedule daily via cron/Task Scheduler):
```bash
python manage.py purge_expired_data --days 90
```

---

## Testing & Security Checks

```bash
# Unit, integration, crypto, RBAC, CSRF, replay, tampering & ML tests
pytest

# Static security analysis (SAST)
bandit -r behaviouralauth/biometric behaviouralauth/behaviouralauth -ll --skip B101,B311

# Django production hardening check
DJANGO_DEBUG=false DJANGO_SECRET_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(50))')" \
  python behaviouralauth/manage.py check --deploy
```

Dynamic testing instructions for **OWASP ZAP** are documented in [security/OWASP_ZAP.md](security/OWASP_ZAP.md) and automated in [.github/workflows/ci.yml](.github/workflows/ci.yml).

---

## Deployment

- **Render:** Use the included `render.yaml` Blueprint (sets `DJANGO_DEBUG=false`, auto-generates `DJANGO_SECRET_KEY`, enforces HTTPS & secure cookies, health check at `/health/`). Supply `TEMPLATE_ENCRYPTION_KEY` in the Render dashboard.
- **Docker:**
  ```bash
  docker build -t behavioural-auth .
  docker run -p 8000:8000 -e DJANGO_SECRET_KEY="..." -e TEMPLATE_ENCRYPTION_KEY="..." behavioural-auth
  ```
- **Firebase Rules:** Deploy `firebase.rules.json` if enabling optional encrypted Firebase sync (`FIREBASE_CREDENTIALS_PATH` and `FIREBASE_DATABASE_URL`).
