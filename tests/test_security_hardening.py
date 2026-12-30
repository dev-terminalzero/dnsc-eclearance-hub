"""Regression tests for auth defaults, lockout scope, OTP gating and audit history."""

import dataclasses
import os
import subprocess
import sys

import pytest
from sqlalchemy import select

import api.main as main_module
from core.config import Settings, settings
from core.models import OfficeType, StaffUser
from security.crypto import generate_clearance_slip_token, hash_password
from security.otp import create_student_otp
from support import REPO_ROOT, TestingSessionLocal, client

STUDENT_ID = "2025-00001"


def test_demo_mode_is_off_by_default(monkeypatch):
    """H7: published starter-kit passwords must require an explicit opt-in."""
    monkeypatch.delenv("DEMO_MODE", raising=False)
    default = Settings()
    assert default.DEMO_MODE is False
    assert default.otp_required_for_inquiry is False  # no SMTP configured

    prod = dataclasses.replace(default, SMTP_HOST="smtp.example.test")
    assert prod.otp_required_for_inquiry is True
    assert dataclasses.replace(prod, REQUIRE_EMAIL_OTP=False).otp_required_for_inquiry is False
    assert dataclasses.replace(prod, DEMO_MODE=True).otp_required_for_inquiry is False


def test_local_dotenv_does_not_leak_into_test_settings():
    """A developer .env must not change test defaults (fresh subprocess)."""
    env_path = REPO_ROOT / ".env"
    if env_path.exists():
        pytest.skip("refusing to touch a developer .env in the repo root")

    env_path.write_text(
        "DEMO_MODE=true\nSMTP_HOST=leaked.example.test\n", encoding="utf-8"
    )
    try:
        env = dict(os.environ)
        for key in ("DEMO_MODE", "SMTP_HOST", "DNSC_DISABLE_DOTENV"):
            env.pop(key, None)
        proc = subprocess.run(
            [
                sys.executable,
                "-c",
                "import sys; sys.path.insert(0, 'tests'); import conftest; "
                "from core.config import settings; "
                "print(settings.DEMO_MODE); print(settings.SMTP_HOST or 'EMPTY')",
            ],
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )
    finally:
        env_path.unlink(missing_ok=True)

    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.splitlines()[-2:] == ["False", "EMPTY"]


def test_lockout_is_scoped_to_source_address(monkeypatch):
    """H6: five bad passwords from one IP must not lock other clients out."""
    import core.config as config_module

    monkeypatch.setattr(
        config_module,
        "settings",
        dataclasses.replace(settings, TRUST_PROXY_HEADERS=True),
    )
    bad = {"X-Forwarded-For": "198.51.100.10"}
    good = {"X-Forwarded-For": "203.0.113.20"}

    for _ in range(main_module.login_lockout.max_failures):
        resp = client.post(
            "/auth/login",
            json={"username": "osa_officer", "password": "wrong"},
            headers=bad,
        )
        assert resp.status_code == 401

    blocked = client.post(
        "/auth/login",
        json={"username": "osa_officer", "password": "OsaPass!2025"},
        headers=bad,
    )
    assert blocked.status_code == 429
    assert "Retry-After" in blocked.headers

    # Same username, different source address: legitimate login still works.
    allowed = client.post(
        "/auth/login",
        json={"username": "osa_officer", "password": "OsaPass!2025"},
        headers=good,
    )
    assert allowed.status_code == 200


def test_startup_refuses_persisted_demo_passwords_outside_demo_mode(monkeypatch):
    """H8: disabling DEMO_MODE cannot leave published demo passwords active."""
    monkeypatch.setattr(main_module, "SessionLocal", TestingSessionLocal)
    monkeypatch.setattr(
        main_module, "settings", dataclasses.replace(settings, DEMO_MODE=False)
    )

    with pytest.raises(RuntimeError, match="registrar_admin"):
        main_module._assert_no_demo_passwords()

    # Close every session: a leaked read transaction holds ACCESS SHARE locks
    # on PostgreSQL that block the fixture's drop_all indefinitely.
    with TestingSessionLocal() as db:
        assert "osa_officer" in main_module._find_demo_password_accounts(db)

    with TestingSessionLocal() as db:
        for user in db.scalars(select(StaffUser)).all():
            user.password_hash = hash_password("RotatedSecret!2026")
        db.commit()

    main_module._assert_no_demo_passwords()
    with TestingSessionLocal() as db:
        assert main_module._find_demo_password_accounts(db) == []


def test_email_otp_really_gates_public_inquiry_and_slips(monkeypatch):
    """H1: with SMTP configured, surname + ID alone cannot unlock a record."""
    monkeypatch.setattr(
        main_module,
        "settings",
        dataclasses.replace(
            settings, DEMO_MODE=False, SMTP_HOST="smtp.example.test", REQUIRE_EMAIL_OTP=True
        ),
    )
    inquiry_headers = {"X-Identity-Factor": "DELA CRUZ"}

    for path in (
        f"/clearance/status/{STUDENT_ID}",
        f"/students/{STUDENT_ID}/clearance",
        f"/students/{STUDENT_ID}/hold-summary",
    ):
        resp = client.get(path, headers=inquiry_headers)
        assert resp.status_code == 403
        assert "Email OTP verification required" in resp.json()["detail"]

    # M5: the OTP request response never leaks delivery/existence.
    otp_request = client.post("/students/request-otp", json={"student_id": STUDENT_ID})
    assert otp_request.status_code == 200
    assert "delivery" not in otp_request.json()
    assert "verification code" in otp_request.json()["message"]

    with TestingSessionLocal() as db:
        code, _expires = create_student_otp(db, STUDENT_ID)
    verified = client.post(
        "/students/verify-otp", json={"student_id": STUDENT_ID, "code": code}
    )
    assert verified.status_code == 200
    token = verified.json()["otp_token"]
    assert token

    authed_headers = {**inquiry_headers, "X-OTP-Token": token}
    assert client.get(f"/clearance/status/{STUDENT_ID}", headers=authed_headers).status_code == 200
    assert client.get(f"/students/{STUDENT_ID}/clearance", headers=authed_headers).status_code == 200
    assert client.get(f"/students/{STUDENT_ID}/hold-summary", headers=authed_headers).status_code == 200

    # A clearance slip token is not an OTP proof, and a proof is bound to one student.
    slip = generate_clearance_slip_token(STUDENT_ID, "DELA CRUZ, Juan M.", "BSIT", "fp")
    assert (
        client.get(
            f"/clearance/status/{STUDENT_ID}",
            headers={**inquiry_headers, "X-OTP-Token": slip},
        ).status_code
        == 403
    )
    assert (
        client.get(
            "/clearance/status/2025-00002",
            headers={"X-Identity-Factor": "SANTOS", "X-OTP-Token": token},
        ).status_code
        in (403, 404)
    )


def test_append_only_clearance_history_records_each_transition():
    """H9: current-state rows have no timeline; audit events preserve every change."""
    auth = ("registrar_admin", "RegAdmin!2025")
    assert client.get("/admin/clearance-history", auth=("osa_officer", "OsaPass!2025")).status_code == 403

    assert client.post(
        "/offices/OSA/sign-off",
        json={"student_id": STUDENT_ID, "status": "HOLD", "remarks": "First hold"},
        auth=("osa_officer", "OsaPass!2025"),
    ).status_code == 200
    assert client.post(
        "/offices/OSA/sign-off",
        json={"student_id": STUDENT_ID, "status": "CLEARED", "remarks": "Resolved"},
        auth=("osa_officer", "OsaPass!2025"),
    ).status_code == 200

    resp = client.get("/admin/clearance-history", params={"student_id": STUDENT_ID}, auth=auth)
    assert resp.status_code == 200
    events = [
        e
        for e in resp.json()["history"]
        if e["office"] == OfficeType.OSA.value
    ]
    assert len(events) >= 2
    assert events[0]["new_status"] == "CLEARED"
    assert events[0]["old_status"] == "HOLD"
    assert events[0]["updated_by"] == "osa_officer"
    assert events[0]["masked_student_id"] == "2025-***01"
    assert events[1]["new_status"] == "HOLD"
    assert events[1]["old_status"] == "PENDING"
