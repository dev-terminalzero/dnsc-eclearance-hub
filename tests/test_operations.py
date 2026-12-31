import asyncio
import hashlib
import json
import logging
import re
from datetime import date
from pathlib import Path
import httpx
import pytest
from sqlalchemy import create_engine, event
from sqlalchemy.engine import Engine

import core.database as database_module
from core.config import settings
from services.holidays import (
    _fallback_holidays,
    _national_heroes_day,
    business_days_remaining,
    calculate_clearance_deadline,
    get_ph_holidays,
)
import services.holidays as holidays_module
import api.main as main_module

from support import (
    REPO_ROOT,
    STATIC_DIR,
    TestingSessionLocal,
    _admin_token,
    _declared_actions,
    client,
)


def test_ph_business_day_calculation():
    start = date(2026, 12, 21)
    deadline = asyncio.run(calculate_clearance_deadline(start, business_days=10))
    assert deadline > date(2027, 1, 4)
    assert deadline.weekday() < 5

def test_national_heroes_day_is_last_monday_of_august():
    assert _national_heroes_day(2026) == date(2026, 8, 31)
    assert _national_heroes_day(2025) == date(2025, 8, 25)

def test_fallback_holidays_include_national_heroes_day():
    assert _national_heroes_day(2026) in _fallback_holidays(2026)

def test_failed_holiday_fetch_is_not_cached(monkeypatch):
    monkeypatch.setattr(holidays_module, "_HOLIDAY_CACHE", {})

    class _BoomClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def get(self, url):
            raise httpx.ConnectError("offline")

    monkeypatch.setattr(holidays_module.httpx, "AsyncClient", _BoomClient)
    fallback = asyncio.run(get_ph_holidays(2099))
    assert fallback == _fallback_holidays(2099)
    assert 2099 not in holidays_module._HOLIDAY_CACHE

def test_business_days_remaining_matches_deadline():
    deadline = asyncio.run(calculate_clearance_deadline(date.today(), business_days=10))
    assert asyncio.run(business_days_remaining(deadline)) == 10

def test_index_carries_no_inline_event_handlers():
    html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")

    for handler in (
        "onclick=",
        "onchange=",
        "onsubmit=",
        "oninput=",
        "ondragover=",
        "ondragleave=",
        "ondrop=",
    ):
        assert handler not in html, handler

def test_generated_markup_carries_no_inline_event_handlers():
    js = (STATIC_DIR / "app.js").read_text(encoding="utf-8")

    assert 'onclick="' not in js
    assert "onclick='" not in js

def test_content_security_policy_forbids_inline_scripts():
    csp = client.get("/health").headers["Content-Security-Policy"]
    directives = dict(
        part.strip().split(" ", 1)
        for part in csp.split(";")
        if " " in part.strip()
    )

    assert directives["script-src"] == "'self'"
    assert "unsafe-inline" not in directives["script-src"]

def test_every_declared_data_action_has_a_handler():
    html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
    js = (STATIC_DIR / "app.js").read_text(encoding="utf-8")

    mappings = {
        "data-action": "CLICK_ACTIONS",
        "data-change-action": "CHANGE_ACTIONS",
        "data-input-action": "INPUT_ACTIONS",
        "data-submit-action": "SUBMIT_ACTIONS",
    }

    for attribute, action_map in mappings.items():
        declared = _declared_actions(html, attribute) | _declared_actions(js, attribute)
        assert declared, attribute

        start = js.index(f"const {action_map} = {{")
        block = js[start : js.index("};", start)]
        handled = set(re.findall(r'"([a-z][a-z-]*)":', block))

        assert not declared - handled, (action_map, declared - handled)

def test_sqlite_pragmas_are_scoped_to_the_hub_engine():
    if not settings.DATABASE_URL.startswith("sqlite"):
        pytest.skip("SQLite PRAGMAs only apply to SQLite databases")

    # Bound to our engine, not to the Engine class, so unrelated engines in the
    # same process keep their own connection settings.
    assert event.contains(database_module.engine, "connect", database_module.set_sqlite_pragma)
    assert not event.contains(Engine, "connect", database_module.set_sqlite_pragma)

    other_engine = create_engine("sqlite://")
    try:
        assert not event.contains(other_engine, "connect", database_module.set_sqlite_pragma)
        with other_engine.connect() as connection:
            assert connection.exec_driver_sql("PRAGMA foreign_keys").scalar() == 0
    finally:
        other_engine.dispose()

def test_docker_image_runs_unprivileged_without_dev_artifacts():
    dockerfile = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "useradd" in dockerfile
    assert "USER appuser" in dockerfile

    ignored = set((REPO_ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines())
    for entry in (".git", ".venv", ".env", "tests", "docs", "*.db"):
        assert entry in ignored, entry

def test_compose_requires_real_secrets_and_a_read_only_root():
    compose = (REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8")

    assert "change-me-in-production" not in compose
    assert "${JWT_SECRET_KEY:?" in compose
    assert "${STARTER_HMAC_KEY:?" in compose
    assert "read_only: true" in compose
    assert "no-new-privileges:true" in compose

def test_holiday_fallback_is_logged(monkeypatch, caplog):
    class _BoomClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def get(self, url):
            raise httpx.ConnectError("nager.date unreachable")

    monkeypatch.setattr(holidays_module.httpx, "AsyncClient", _BoomClient)
    holidays_module._HOLIDAY_CACHE.pop(2031, None)

    with caplog.at_level(logging.WARNING, logger="zenith.holidays"):
        result = asyncio.run(get_ph_holidays(2031))

    assert date(2031, 1, 1) in result
    assert any("built-in PH holiday calendar" in record.message for record in caplog.records)
    # A degraded calendar is never cached.
    assert 2031 not in holidays_module._HOLIDAY_CACHE

def test_scheduler_cycle_does_not_leak_error_details(monkeypatch, capsys):
    import scheduler as scheduler_module

    async def _boom():
        raise RuntimeError("http://registrar.internal/api?key=SUPER-SECRET")

    monkeypatch.setattr(scheduler_module, "fetch_all_registrar_students", _boom)
    monkeypatch.setattr(scheduler_module, "SessionLocal", TestingSessionLocal)
    monkeypatch.setattr(
        scheduler_module,
        "scan_drop_folder",
        lambda db: {"file.csv": {"processed": 1, "rejected": 0}},
    )

    stats = asyncio.run(scheduler_module.run_scheduled_cycle())
    capsys.readouterr()

    assert stats["drop_folder"] == {"file.csv": {"processed": 1, "rejected": 0}}
    assert "SUPER-SECRET" not in json.dumps(stats)

def test_admin_import_does_not_echo_upstream_errors(tmp_path: Path, monkeypatch, caplog):
    async def _boom():
        raise RuntimeError("http://registrar.internal/api?key=SUPER-SECRET")

    monkeypatch.setattr(main_module, "fetch_all_registrar_students", _boom)
    monkeypatch.setattr(
        main_module,
        "scan_drop_folder",
        lambda db: {},
    )

    headers = {"Authorization": "Bearer " + _admin_token()}
    with caplog.at_level(logging.WARNING, logger="zenith.api"):
        response = client.post("/admin/trigger-import", headers=headers)

    assert response.status_code == 200
    assert "SUPER-SECRET" not in response.text
    assert "registrar.internal" not in response.text
    assert "Registrar sync failed" in response.text

def test_optional_libraries_are_lazy_loaded():
    html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
    js = (STATIC_DIR / "app.js").read_text(encoding="utf-8")

    # Neither the 128 KB QR scanner nor the QR generator ships on first paint.
    assert "jsQR.min.js" not in html
    assert "qrcode.min.js" not in html
    assert "ensureJsQRLoaded" in js
    assert "ensureQRCodeLoaded" in js

def test_frontend_does_not_patch_the_global_fetch():
    js = (STATIC_DIR / "app.js").read_text(encoding="utf-8")

    # No fabricated empty responses and no monkey-patched window.fetch.
    assert "window.fetch =" not in js
    assert "_origFetch" not in js
    assert "new Response(" not in js


def test_index_asset_urls_are_content_hashed():
    response = client.get("/")

    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-cache"

    assets = dict(re.findall(r'/static/([\w.]+)\?v=([0-9a-f]{8})', response.text))
    assert "app.js" in assets and "styles.css" in assets, assets

    for name, version in assets.items():
        expected = hashlib.sha256((STATIC_DIR / name).read_bytes()).hexdigest()[:8]
        assert version == expected, name


def test_qr_scanner_loads_jsqr_and_survives_drop_zone_reset():
    """H2/H3: jsQR must be fetched on demand, and the file input cannot live
    inside the drop zone whose innerHTML is replaced on login/logout."""
    html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
    js = (STATIC_DIR / "app.js").read_text(encoding="utf-8")

    assert html.index('id="qrImageInput"') < html.index('id="qrDropZone"')
    scanner = js.split("async function processQRImageFile", 1)[1].split(
        "// --- TAB 2", 1
    )[0]
    assert "await ensureJsQRLoaded();" in scanner
    assert "typeof jsQR !== \"undefined\"" in scanner


def test_session_expiry_tamper_gating_and_failure_alerts_are_wired():
    """M1/M2/M4: 401s trigger the shared expiry handler, public verifiers
    cannot use the staff-only tamper demo, and bulk actions check res.ok."""
    js = (STATIC_DIR / "app.js").read_text(encoding="utf-8")

    wrapper = js.split("async function fetchWithSessionCheck", 1)[1].split(
      "function handleSessionExpired", 1
    )[0]
    assert "if (res.status === 401)" in wrapper
    assert "handleSessionExpired();" in wrapper

    verify = js.split("async function verifySlip", 1)[1].split(
        "async function simulateTamperRevocation", 1
    )[0]
    assert 'setShown(tamperSec, currentAuth ? "block" : "none");' in verify

    tamper = js.split("async function simulateTamperRevocation", 1)[1].split(
        "// --- TAB 4", 1
    )[0]
    assert "Staff authentication is required to simulate a hold." in tamper
    assert "if (!res.ok)" in tamper

    fast_clear = js.split("async function adminFastClearStudent", 1)[1].split(
        "// --- TAB 2", 1
    )[0]
    assert "fetchWithSessionCheck(`/offices/${off}/sign-off`" in fast_clear
    assert "if (!res.ok)" in fast_clear


def test_mobile_breakpoint_contains_header_tab_and_toolbar_overflow_fixes():
    """At 375px the overflow came from the signed-in user menu, the tab bar
    and the office queue toolbar; tables already scroll horizontally. This
    contract test guards the CSS rules (visual verification needs a browser).
    """
    css = (STATIC_DIR / "styles.css").read_text(encoding="utf-8")
    mobile = css.split("@media (max-width: 640px)", 1)[1].split("\n      }", 1)[0]

    for fragment in (
        ".header-content",
        ".user-menu-btn",
        ".nav-tabs",
        "#officePortalContent .card > .u-d-flex",
        "#officeSelect",
        "min-width: 0 !important",
    ):
        assert fragment in mobile, f"missing mobile overflow fix: {fragment}"


def test_templates_carry_no_inline_styles():
    csp = client.get("/health").headers["Content-Security-Policy"]
    directives = dict(
        part.strip().split(" ", 1) for part in csp.split(";") if " " in part.strip()
    )

    # Stylesheets are same-origin only, and nothing needs the attribute
    # allowance any more: the templates were moved onto utility classes and the
    # hidden attribute.
    assert directives["style-src"] == "'self'"
    assert "style-src-attr" not in directives
    assert "unsafe-inline" not in csp

    for name in ("index.html", "app.js", "styles.css"):
        text = (STATIC_DIR / name).read_text(encoding="utf-8")
        assert not re.search(r'\sstyle="', text), f"inline style left in {name}"
        assert "<style" not in text, f"inline <style> block in {name}"


def test_every_utility_class_used_is_defined():
    css = (STATIC_DIR / "styles.css").read_text(encoding="utf-8")
    defined = set(re.findall(r"^\.(u-[a-z0-9-]+) \{", css, re.M))
    used = set()
    for name in ("index.html", "app.js"):
        used |= set(re.findall(r"\bu-[a-z0-9-]+\b", (STATIC_DIR / name).read_text(encoding="utf-8")))

    assert defined, "no utilities found in styles.css"
    assert used <= defined, f"used but undefined: {sorted(used - defined)}"
    assert defined <= used, f"defined but unused: {sorted(defined - used)}"


def test_hidden_attribute_is_the_single_hide_mechanism():
    css = (STATIC_DIR / "styles.css").read_text(encoding="utf-8")
    html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
    app_js = (STATIC_DIR / "app.js").read_text(encoding="utf-8")

    # One global rule hides marked panels, whatever the component says.
    assert "[hidden] { display: none !important; }" in css
    # The static markup uses the attribute, and JS keeps it in step.
    assert 'id="printableSlip"' in html and re.search(
        r'id="printableSlip"[^>]*\bhidden\b', html, re.S
    )
    assert "el.hidden = display === \"none\";" in app_js
    # No code may reintroduce an inline style attribute.
    assert 'style="' not in app_js


def test_configure_logging_installs_one_handler_on_a_bare_root_logger():
    """`uvicorn api.main:app` leaves the root logger unconfigured.

    Without a handler the app's logger.info() lines are discarded, so the
    application installs one itself. The call must be idempotent: a second
    import (or a reload) must not stack duplicate handlers and duplicate every
    line.
    """
    import sys

    from core.logging_config import configure_logging

    root = logging.getLogger()
    saved_handlers, saved_level = root.handlers[:], root.level
    root.handlers = []
    try:
        assert configure_logging("DEBUG") is True
        assert root.level == logging.DEBUG
        assert len(root.handlers) == 1
        assert isinstance(root.handlers[0], logging.StreamHandler)
        assert root.handlers[0].stream is sys.stderr

        assert configure_logging("INFO") is False
        assert len(root.handlers) == 1
    finally:
        root.handlers = saved_handlers
        root.setLevel(saved_level)


def test_configure_logging_leaves_an_existing_configuration_alone():
    """A deployment with --log-config (or pytest) keeps control of logging."""
    from core.logging_config import configure_logging

    root = logging.getLogger()
    saved_handlers = root.handlers[:]
    marker = logging.NullHandler()
    root.handlers = [marker]
    try:
        assert configure_logging("DEBUG") is False
        assert root.handlers == [marker]
    finally:
        root.handlers = saved_handlers


def test_demo_otp_code_is_emitted_to_a_configured_handler(monkeypatch):
    """The demo promises the code "has been sent" and shows it in the console.

    It is written with logger.info(), which only reaches anyone when a handler
    is configured - the exact gap that made a demo student unable to sign in.
    """
    from dataclasses import replace

    import security.otp as otp_module

    monkeypatch.setattr(
        otp_module, "settings", replace(otp_module.settings, DEMO_MODE=True, SMTP_HOST="")
    )

    captured: list[logging.LogRecord] = []
    handler = logging.Handler()
    handler.emit = captured.append  # type: ignore[method-assign]

    otp_logger = logging.getLogger("security.otp")
    otp_logger.addHandler(handler)
    saved_level = otp_logger.level
    otp_logger.setLevel(logging.INFO)
    try:
        delivery = otp_module.send_otp_email("juan@dnsc.edu.ph", "2025-00001", "424242")
    finally:
        otp_logger.removeHandler(handler)
        otp_logger.setLevel(saved_level)

    assert delivery == "console"
    assert any("424242" in record.getMessage() for record in captured)


def test_every_workflow_action_is_sha_pinned():
    """CI supply chain: every ``uses:`` is pinned to a full commit SHA.

    A floating major-version tag can be re-pointed upstream, silently
    changing what runs on every push; the ``# v7`` comment beside each pin
    records the major version the SHA was resolved from.
    """
    workflows = REPO_ROOT / ".github" / "workflows"
    pinned = 0
    for path in sorted(workflows.glob("*.yml")):
        refs = re.findall(r"uses:\s*[\w./-]+@([^\s#]+)", path.read_text(encoding="utf-8"))
        for ref in refs:
            assert re.fullmatch(r"[0-9a-f]{40}", ref), f"{path.name}: {ref} is not a full SHA"
            pinned += 1
    assert pinned >= 10, pinned


def test_docker_smoke_workflow_boots_the_compose_stack():
    """The docker workflow must exercise the deployment path, not just build.

    It starts the real compose stack with the two secrets compose refuses
    to boot without, waits on /health, verifies the migrated database
    landed on the volume, and always tears the stack down.
    """
    workflow = (REPO_ROOT / ".github" / "workflows" / "docker.yml").read_text(encoding="utf-8")

    assert "docker compose up -d --build" in workflow
    assert "http://127.0.0.1:8000/health" in workflow
    assert '"healthy"' in workflow
    assert "test -f /data/dnsc_hub.db" in workflow
    assert "JWT_SECRET_KEY" in workflow
    assert "STARTER_HMAC_KEY" in workflow
    assert "docker compose logs" in workflow
    assert "if: always()" in workflow
    assert "docker compose down -v" in workflow


def test_header_logo_is_a_marked_temporary_placeholder():
    """Until ICT provides the official logo asset, the header badge is a
    plain text placeholder — labelled as such for assistive tech and
    sighted users, and never a reproduction of the official seal. When the
    real asset arrives this test is updated to assert the <img> instead.
    """
    html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
    css = (STATIC_DIR / "styles.css").read_text(encoding="utf-8")

    assert 'class="brand-placeholder"' in html
    assert "Temporary placeholder" in html
    assert "official logo to be provided by ICT" in html
    assert ".brand-placeholder" in css
