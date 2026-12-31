# Davao del Norte State College (DNSC) - e-Clearance Hub

A centralized, automated clearance aggregation system for Davao del Norte State College (DNSC) that replaces paper clearance forms with a multi-office digital hub.

**IT312 - Systems Integration and Architecture (Track A)**.

---

## 1. System Overview

The DNSC e-Clearance Hub integrates data across four institutional offices:

1. **Registrar's Office**: REST API golden record master list with `Retry-After`-aware backoff for 429/5xx/timeouts and Leave of Absence (LOA) hold gating.
2. **Library**: HMAC-SHA256 verified XML file drops with multi-card fine/book aggregation and defensive XML parsing.
3. **Accounting Office**: HMAC-SHA256 verified CSV balance drops with currency sanitization.
4. **Office of Student Affairs (OSA)**: Direct authenticated REST API sign-offs with Role-Based Access Control (RBAC).

**Enrolment status policy.** A Registrar record clears the Registrar requirement only when the status is `ENROLLED`. `LOA`, plus the other known non-enrolled statuses (`DROPPED`, `GRADUATED`, `TRANSFERRED`, `WITHDRAWN`, `AWOL`, `INACTIVE`, `SHIFTED`, `SUSPENDED`), place a Registrar hold with the reason recorded. Any unrecognised status string is quarantined in the ingestion rejection log rather than guessed at.

**Clearance gate.** A signed clearance slip is minted only from a complete snapshot: all four offices must have a record and each must be `CLEARED`. A student with records from fewer than four offices stays `PENDING_HOLDS`, and `GET /clearance/status/{student_id}` and `GET /students/{student_id}/clearance` share the same gate, so they always agree.

---

## 2. Environment Variables

Copy `.env.example` to `.env`. `core/config.py` loads it automatically on startup
(thanks to `python-dotenv`), so exporting variables manually is optional.

| Variable | Description |
| :--- | :--- |
| DATABASE_URL | SQLite connection URL (WAL mode enabled automatically) |
| JWT_SECRET_KEY | HS256 signing key for clearance slips. If unset, a random per-process key is generated and a warning is logged (slips do not survive a restart). |
| JWT_ALGORITHM | Token algorithm header. Only `HS256` is accepted. |
| JWT_EXPIRATION_DAYS | Slip validity in days (default `30`). |
| STARTER_HMAC_KEY | Shared secret key for verifying CSV and XML drop manifests |
| REGISTRAR_API_URL | Registrar collection endpoint. Must include the path (the client appends `?page=...&size=...`). |
| REGISTRAR_API_KEY | Authentication key sent via `X-API-Key` header |
| DROP_FOLDER_PATH | Local directory containing HMAC-signed batch drops |
| DROP_MANIFEST_MAX_AGE_SECONDS | Max age (seconds) of signed drop manifests carrying `issued_at` (default `86400`) |
| DEMO_MODE | Enables published demo passwords and `/auth/demo-accounts` (default `false`; set `true` only for local demos) |
| REQUIRE_EMAIL_OTP | Require a verified email OTP proof on public inquiry endpoints when `SMTP_HOST` is set and `DEMO_MODE=false` (default `true`) |
| NAGER_DATE_BASE_URL | Nager.Date API endpoint for Philippine public holidays |
| CORS_ALLOW_ORIGINS | Comma-separated browser origins allowed to call the API with credentials |
| STAFF_PASSWORD_\<USERNAME\> | Password for a seeded staff role (`OSA_OFFICER`, `LIBRARY_STAFF`, `ACCOUNTING_STAFF`, `REGISTRAR_ADMIN`). Required for each role when `DEMO_MODE=false`; roles without one are not created and a startup error names the missing variables |
| LOG_LEVEL | Level for the application's own loggers (default `INFO`). uvicorn configures only its own loggers, so the app installs a stderr handler itself; `DEBUG`, `INFO`, `WARNING`, `ERROR` |

> **Security Note:** Never commit your live `.env` file to source control.
> The starter-kit HMAC/Registrar keys and staff passwords are public demo
> values. With `DEMO_MODE=false` the Hub refuses to seed any account whose
> `STAFF_PASSWORD_<USERNAME>` is unset, so a real deployment cannot boot with
> the published demo passwords; set the four passwords before the first start.
> On startup with `DEMO_MODE=false`, the Hub also refuses to boot if any
> existing staff account still has one of the published demo passwords; rotate
> it with `python scripts/manage_staff.py reset-password <username> <password>`.
>
> **Demo OTP codes are printed to the server console.** With `DEMO_MODE=true` and no
> `SMTP_HOST`, `/students/request-otp` writes the six-digit code to stderr as
> `INFO: security.otp - [DEMO_MODE OTP] Student <id>: code=<code>`. If you see the
> code nowhere, check that you are looking at the uvicorn process's own output and
> that `LOG_LEVEL` is `INFO` or lower.

### Public student inquiry

`GET /clearance/status/{student_id}`, `GET /students/{student_id}/clearance`
and `GET /students/{student_id}/hold-summary` require a knowledge factor: the
student's registered email **or** surname, matched exactly. The factor is sent
in the `X-Identity-Factor` request header, never as a query parameter, because
query strings are written to access logs, kept in browser history and forwarded
in `Referer` headers. An unknown Student ID **and** a failed identity
challenge both get the same `404 Student record not found…` answer on every one
of these endpoints, so a guessed ID cannot be confirmed, and the response never
echoes the submitted ID back.

When `SMTP_HOST` is configured and `DEMO_MODE=false`, a surname is no longer
enough: `/students/request-otp` sends a six-digit code and
`/students/verify-otp` returns a short-lived `otp_token` bound to that student
ID. Public inquiry requests must send it in the `X-OTP-Token` header (the UI
stores it automatically after verification). Without a valid proof, the
endpoints answer `403 Email OTP verification required`.

```bash
curl -H "X-Identity-Factor: DELA CRUZ" \
  http://127.0.0.1:8000/students/2025-00001/clearance
```

Staff endpoints (queues, sign-off, reports, audit logs) require HTTP Basic
authentication and role-based authorization.

---

## 3. Installation & Setup

### Prerequisites
- Python 3.11 or newer (64-bit)
- PowerShell (Windows 10/11) for the one-click launcher; any shell works for the manual steps

### Setup Virtual Environment

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt

```

---

## 4. Running the System

### Option A: One-Click Launch
- Launches the Registrar Mock API (port 8001), generates signed drop files, and starts the FastAPI Hub (port 8000):
```powershell
.\start_servers.ps1

```

###  Option B: Manual Service Launch
- Terminal 1 — Registrar Mock API plus signed drop-folder bundles (first-party demo data):
```powershell
python scripts\seed_demo.py

```
- Only want the drop bundles, with no mock API?
```powershell
python scripts\seed_demo.py --drops-only

```

- Terminal 2 — FastAPI Hub Server:
```powershell
uvicorn api.main:app --reload --port 8000

```

---

## 5. Web Client UI & API Access
- **Single-Page Web Client UI:** Open http://127.0.0.1:8000/ in your browser.
    - Role Tabs: Student Clearance Inquiry, Staff Sign-Off Queue, Counter Verifier (QR/Slip), Admin Pipeline Control.
    - Clearance progress: the Student Clearance tab renders a live 0-of-4 progress bar (Registrar, Library, Accounting, OSA) with explicit *Cleared* / *On hold* / *Pending* labels and an accessible `role="progressbar"` summary.
- **Registrar summary reports:** `GET /reports/registrar` (alias `/reports/clearance-summary`) accepts `?format=json|csv|xml|pdf` and requires the Registrar account or an administrator.
    - `format=pdf` streams a print-ready PDF (ReportLab) with the academic period, totals and a per-student table.
    - If the PDF renderer fails, the endpoint returns the CSV export with `X-Report-Fallback: csv` (and `X-Report-Requested-Format: pdf`) so the report is never lost.
- **Interactive API Documentation (Swagger):** http://127.0.0.1:8000/docs
- **Health Check:** http://127.0.0.1:8000/health

---

## 6. Running Ingestion Pipelines & Schedulers

- **Trigger Full Pipeline via REST API**
```powershell
curl.exe -X POST "http://127.0.0.1:8000/admin/trigger-import?poll_registrar=true" -u "registrar_admin:RegAdmin!2025"

```

- **Run Standalone Scheduled Ingestion & Hold Summary**
```powershell
# Single run with Registrar polling
python scheduler.py --once

# Single run with drop folder files only
python scheduler.py --once --no-registrar

# Continuous background daemon (e.g., every 5 minutes)
python scheduler.py --interval 300

```

---

### 7. Running the Automated Test Suite
- Run the full pytest suite (188 unit, integration, trap, and security tests, split by area):
```powershell
python -m pytest -v

```
- The suite is organised as `tests/support.py` (engine, app wiring, helpers), `tests/conftest.py` (per-test fixtures) and one module per area: `test_crypto_and_identity`, `test_auth_and_seeding`, `test_api_clearance`, `test_data_integrity_feeds`, `test_importers`, `test_manual_hold_protection`, `test_migrations`, `test_operations`, `test_reports_pdf`, `test_security_hardening`, `test_feed_and_holiday_hardening`, `test_manage_staff`, `test_scheduler_main`.
- Lint and syntax checks: `ruff check .` (config in `pyproject.toml`), plus a `frontend` CI job that runs `node --check static/app.js` so the served script is proven to parse.
- Coverage: the `coverage` CI job runs the suite under `pytest-cov` (reporting only, no fail-under gate yet) and uploads `coverage.xml`/`coverage.json` artifacts; the term-missing table is in its job log. Locally: `python -m pytest -q --cov=api --cov=core --cov=importers --cov=security --cov=services --cov=scheduler --cov-report=term-missing`.
- Dependency review: `pip-audit -r requirements.txt` runs as its own CI job and blocks the build; pins are updated by hand in reviewed, human-authored commits (no dependency bots — see `PROJECT_DIRECTIVES.md` rules 38–41). One advisory is ignored with a reason: `CVE-2026-137940` in Pillow has no fixed release yet and needs `ImageMath` arithmetic on a crafted TIFF, which this app never does — Pillow is only a reportlab dependency and the PDF path is text-only.
- Run the same tests against PostgreSQL instead of in-memory SQLite:
```powershell
$env:TEST_DATABASE_URL = "postgresql+psycopg2://dnsc:dnsc@localhost:5432/dnsc_test"
python -m pytest -v
```
  The full 188-test suite passes unchanged on PostgreSQL 16 (CI runs it on a stock
  `postgres:16` service container, and it was verified locally over both TCP and a
  Unix socket), so the SQLite test database is a speed choice, not a coverage limit.
  Without Docker you can get a throwaway server with `pip install pgserver`:
  `pgserver.get_server("pgdata").get_uri()` prints the `TEST_DATABASE_URL` to use.

---

## 8. Database Migrations, Frontend Layout & Deployment
- **Alembic migrations:** Run `alembic upgrade head` before starting against a new or existing database. The migrations are tested, not just shipped: `tests/test_migrations.py` runs the real Alembic CLI against a throwaway database, compares the migrated schema with the ORM metadata (the `alembic check` comparison), and asserts `downgrade base` really reverses it — on SQLite and, in the PostgreSQL CI job, on `postgres:16` as well. A `DATABASE_URL` containing `%` (an encoded password or socket path) is handled explicitly, because `configparser` would otherwise abort the upgrade the container runs on boot.
- **Demo quick-fill toggle:** Set `DEMO_MODE=false` in `.env` to hide the one-click demo credential selector on the staff login modal (exposed via `GET /health`) and to stop seeding the published demo staff passwords. Set the four `STAFF_PASSWORD_<USERNAME>` values before the first start.
- **Frontend assets:** Zero-build static client split into `static/index.html`, `static/styles.css`, and `static/app.js`. Both optional libraries (`jsQR` for scanning, `qrcode` for generating slips) are injected on demand, so first paint ships neither, and the client never patches `window.fetch`.
- **Staff sessions:** bearer tokens are stored only as SHA-256 digests; the plaintext token is returned once, by `POST /auth/login`. Upgrading from a build that stored plaintext tokens invalidates existing staff sessions, so staff sign in again once. Expired session rows are purged on startup.
- **Cache policy:** `/auth/`, `/students/`, `/clearance/status/`, `/reports/`, `/offices/` and `/admin/` responses carry `Cache-Control: no-store`; `/static/` assets are cacheable for a day and every `/static/` URL in the served page carries a content hash (`?v=<sha256[:8]>`) that the `/` route appends automatically, so a deploy can never serve new JavaScript under an old cache key. The page itself is served `no-cache` so the new hashes are always picked up.
- **Ingestion resilience:** each Registrar record is written inside its own savepoint, so one bad row (validation trap, duplicate key, constraint violation) is quarantined in the rejection log without discarding the rest of the batch.
- **Upstream retries:** the Registrar client retries 429/500/502/503/504 and connection timeouts up to three times, honouring `Retry-After` and otherwise backing off exponentially with jitter; a 4xx such as a bad API key fails fast instead of hammering the upstream.
- **Throttling:** `POST /auth/login` and HTTP Basic staff authentication share a per-username lockout (5 failures, 60 s) plus a per-IP failure limiter (10 failures/min) that only counts failures, so polling clients are never throttled. `POST /verify-slip` is rate limited per client IP.
- **Drop-folder limits:** a signed drop larger than 16 MiB is refused before it is parsed, logged in the rejection table and moved to `quarantine/`, so a runaway or hostile file cannot exhaust the worker.
- **Manifest hardening:** a manifest that is not a JSON object, or whose `signature`/`sha256` is not a string, is rejected as a `SecurityError` instead of raising a `TypeError` (500). Both the signature and the payload digest are compared in constant time.
- **Scheduler:** `python scheduler.py` runs each cycle under a try/except, logs results instead of printing them, and handles `SIGINT`/`SIGTERM` by finishing the current cycle and exiting cleanly; the sleep is sliced so a stop request is honoured promptly.
- **Degraded holiday calendar:** when Nager.Date is unreachable the built-in PH calendar is used **and** a warning is logged, so an SLA deadline computed from a fallback is never silent.
- **Content-Security-Policy:** the served page carries `script-src 'self'` and `style-src 'self'` with no `'unsafe-inline'` anywhere — not for scripts, not for styles, and not for style attributes. The templates carry no `style=""` at all: they use the utility classes at the end of `static/styles.css` and the `hidden` attribute, and `static/index.html` holds no `<style>` elements and no `on*` attributes. Interactive elements declare intent with `data-action` / `data-change-action` / `data-input-action` / `data-submit-action` attributes that one delegated listener per event type in `static/app.js` dispatches.
- **Database PRAGMAs:** WAL, `synchronous=NORMAL`, `busy_timeout` and `foreign_keys=ON` are attached to the Hub's own engine instance rather than to the `Engine` class, so tests, Alembic and any other engine in the process keep their own connection settings.
- **Docker:** Build and start the Hub API with `docker compose up --build` (runs `alembic upgrade head` automatically on boot). `JWT_SECRET_KEY` and `STARTER_HMAC_KEY` are required — compose refuses to start without them instead of falling back to a published placeholder. The image runs as the unprivileged `appuser` with a read-only root filesystem, no new privileges and all capabilities dropped; only the `hub_data` and `hub_drop_folder` volumes plus `/tmp` are writable. `.dockerignore` keeps `.git`, `.venv`, secrets, tests, docs and demo scripts out of the image. CI also boot-smokes this stack (`docker` workflow): the image is built and started with dummy secrets, `/health` must answer, the migrated database must exist on the volume, and the stack is always torn down.

  ```bash
  export JWT_SECRET_KEY=$(openssl rand -hex 32)
  export STARTER_HMAC_KEY=$(openssl rand -hex 32)
  docker compose up --build
  ```

---

## 9. Contributing & Branch Naming
- **Branch names:** Every branch created for work in this repository and pushed to `origin` must be renamed/chosen as a short, descriptive `<type>/<slug>` name (e.g. `fix/manual-hold-import`) — with no connection to Arena or any LLM/AI tool, session ID, or generated workspace name. Rename any automatically created tool/session branch before pushing it. See [CONTRIBUTING.md](CONTRIBUTING.md) for the full rule, examples, and rename steps.
