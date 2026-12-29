import dataclasses
import json
import logging
from datetime import datetime, timedelta, timezone
import pytest
from sqlalchemy import select

from core.config import settings
from core.models import (
    StaffSession,
)
from security.crypto import (
    verify_password,
)
from security.sessions import hash_session_token
import api.main as main_module

from support import (
    TEST_ENGINE,
    TestingSessionLocal,
    _clear_staff_password_env,
    _run_startup_seed,
    _staff_users_by_name,
    _wipe_staff_users,
    client,
)


def test_student_inquiry_requires_identity_factor():
    assert client.get("/students/2025-00001/clearance").status_code == 404
    bypass = client.get("/students/2025-00001/clearance", headers={"X-Identity-Factor": "a"})
    assert bypass.status_code == 404
    ok = client.get("/students/2025-00001/clearance", headers={"X-Identity-Factor": "DELA CRUZ"})
    assert ok.status_code == 200
    assert ok.json()["student_id"] == "2025-00001"

def test_clearance_status_requires_identity_factor():
    assert client.get("/clearance/status/2025-00001").status_code == 404
    assert client.get(
        "/clearance/status/2025-00001", headers={"X-Identity-Factor": "x"}
    ).status_code == 404
    ok = client.get(
        "/clearance/status/2025-00001", headers={"X-Identity-Factor": "juan@dnsc.edu.ph"}
    )
    assert ok.status_code == 200

def test_hold_summary_requires_identity_factor():
    assert client.get("/students/2025-00001/hold-summary").status_code == 404
    ok = client.get(
        "/students/2025-00001/hold-summary", headers={"X-Identity-Factor": "DELA CRUZ"}
    )
    assert ok.status_code == 200

def test_a_wrong_factor_is_indistinguishable_from_an_unknown_student_id():
    """No existence oracle: a real ID with a bad factor looks exactly like a
    made-up ID."""
    reference = client.get(
        "/students/2025-99999/clearance", headers={"X-Identity-Factor": "NOBODY"}
    )
    for path in (
        "/students/2025-00001/clearance",  # real student, wrong factor
        "/clearance/status/2025-00001",
        "/students/2025-00001/hold-summary",
    ):
        response = client.get(path, headers={"X-Identity-Factor": "NOBODY"})
        assert response.status_code == reference.status_code, path
        assert response.json() == reference.json(), path
        assert path.split("/")[2] not in response.text, path

def test_session_login_issues_bearer_token():
    resp = client.post(
        "/auth/login", json={"username": "osa_officer", "password": "OsaPass!2025"}
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["token"]
    assert body["office"] == "OSA"
    assert body["is_admin"] is False
    assert "password" not in body

    queue = client.get(
        "/offices/OSA/queue", headers={"Authorization": f"Bearer {body['token']}"}
    )
    assert queue.status_code == 200

def test_session_tokens_are_stored_only_as_digests():
    token = client.post(
        "/auth/login", json={"username": "osa_officer", "password": "OsaPass!2025"}
    ).json()["token"]

    with TestingSessionLocal() as db:
        sessions = db.scalars(select(StaffSession)).all()

    assert len(sessions) == 1
    stored = sessions[0].token
    assert stored != token
    assert stored == hash_session_token(token)
    assert len(stored) == 64
    assert token not in stored

def test_stored_session_digest_cannot_be_replayed_as_a_bearer_token():
    token = client.post(
        "/auth/login", json={"username": "osa_officer", "password": "OsaPass!2025"}
    ).json()["token"]

    with TestingSessionLocal() as db:
        stored_digest = db.scalars(select(StaffSession)).one().token

    # A database leak hands the attacker the digest, which must be useless.
    replay = client.get(
        "/offices/OSA/queue", headers={"Authorization": f"Bearer {stored_digest}"}
    )
    assert replay.status_code == 401

    # The real token still works, and logout still revokes by plaintext token.
    assert client.get(
        "/offices/OSA/queue", headers={"Authorization": f"Bearer {token}"}
    ).status_code == 200
    assert client.post(
        "/auth/logout", headers={"Authorization": f"Bearer {token}"}
    ).status_code == 200
    with TestingSessionLocal() as db:
        assert db.scalars(select(StaffSession)).all() == []

def test_session_login_rejects_bad_password():
    resp = client.post(
        "/auth/login", json={"username": "osa_officer", "password": "wrong"}
    )
    assert resp.status_code == 401

def test_invalid_bearer_token_is_rejected():
    resp = client.get(
        "/offices/OSA/queue", headers={"Authorization": "Bearer not-a-real-token"}
    )
    assert resp.status_code == 401

def test_logout_revokes_token():
    token = client.post(
        "/auth/login", json={"username": "osa_officer", "password": "OsaPass!2025"}
    ).json()["token"]
    assert client.get(
        "/offices/OSA/queue", headers={"Authorization": f"Bearer {token}"}
    ).status_code == 200
    assert client.post(
        "/auth/logout", headers={"Authorization": f"Bearer {token}"}
    ).status_code == 200
    assert client.get(
        "/offices/OSA/queue", headers={"Authorization": f"Bearer {token}"}
    ).status_code == 401

def test_expired_session_is_rejected():
    db = TestingSessionLocal()
    try:
        db.add(StaffSession(
            token=hash_session_token("expired-token"),
            username="osa_officer",
            created_at=datetime.now(timezone.utc) - timedelta(hours=2),
            expires_at=datetime.now(timezone.utc) - timedelta(hours=1),
        ))
        db.commit()
    finally:
        db.close()
    resp = client.get(
        "/offices/OSA/queue", headers={"Authorization": "Bearer expired-token"}
    )
    assert resp.status_code == 401

def test_session_login_returns_server_side_role():
    resp = client.post(
        "/auth/login", json={"username": "registrar_admin", "password": "RegAdmin!2025"}
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["office"] == "REGISTRAR"
    assert body["is_admin"] is True

def test_rate_limiter_blocks_excess_requests():
    from fastapi import HTTPException
    from security.rate_limit import SlidingWindowRateLimiter

    limiter = SlidingWindowRateLimiter(max_requests=2, window_seconds=60)
    limiter.check("client-1")
    limiter.check("client-1")
    with pytest.raises(HTTPException) as exc_info:
        limiter.check("client-1")
    assert exc_info.value.status_code == 429
    assert "Retry-After" in exc_info.value.headers
    # Different key is unaffected.
    limiter.check("client-2")

def test_student_otp_full_lifecycle_and_safe_fallback(monkeypatch):
    from dataclasses import replace
    from core.models import StudentOTP
    import security.otp as otp_module
    from security.otp import create_student_otp, send_otp_email, verify_student_otp

    # Make the test independent of any local .env overrides.
    monkeypatch.setattr(
        otp_module, "settings", replace(otp_module.settings, DEMO_MODE=True, SMTP_HOST="")
    )

    with TestingSessionLocal() as db:
        # Unknown student request must not enumerate or error.
        unknown = client.post("/students/request-otp", json={"student_id": "2099-99999"})
        assert unknown.status_code == 200
        assert "verification code" in unknown.json()["message"]

        # Known student OTP creation + single-use verification.
        code, _exp = create_student_otp(db, "2025-00001")
        assert len(code) == 6 and code.isdigit()

        # Wrong code fails.
        bad = client.post(
            "/students/verify-otp",
            json={"student_id": "2025-00001", "code": "000000" if code != "000000" else "999999"},
        )
        assert bad.status_code == 401

        # Correct code succeeds once, then is consumed.
        ok = client.post("/students/verify-otp", json={"student_id": "2025-00001", "code": code})
        assert ok.status_code == 200
        assert ok.json()["verified"] is True

        replay = client.post("/students/verify-otp", json={"student_id": "2025-00001", "code": code})
        assert replay.status_code == 401

        # Expired OTP is rejected and removed.
        expired_code, _ = create_student_otp(db, "2025-00001")
        row = db.scalar(select(StudentOTP).where(StudentOTP.student_id == "2025-00001"))
        row.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
        db.commit()
        assert verify_student_otp(db, "2025-00001", expired_code) is False

        # Safe fallback when SMTP_HOST is empty in DEMO_MODE.
        delivery = send_otp_email("juan.delacruz@dnsc.edu.ph", "2025-00001", "123456")
        assert delivery == "console"

def test_login_lockout_tracker_blocks_after_max_failures():
    from fastapi import HTTPException
    from security.rate_limit import LoginLockoutTracker

    tracker = LoginLockoutTracker(max_failures=3, lockout_seconds=60)
    tracker.record_failure("alice")
    tracker.record_failure("alice")
    tracker.check("alice")  # not locked yet
    tracker.record_failure("alice")
    with pytest.raises(HTTPException) as exc_info:
        tracker.check("alice")
    assert exc_info.value.status_code == 429
    assert "Retry-After" in exc_info.value.headers
    # Different username is unaffected.
    tracker.check("bob")
    # Reset clears lockout.
    tracker.record_success("alice")
    tracker.check("alice")

def test_security_headers_and_no_store_on_sensitive_routes():
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert resp.headers.get("X-Frame-Options") == "DENY"
    assert resp.headers.get("Referrer-Policy") == "no-referrer"
    assert "camera=(self)" in (resp.headers.get("Permissions-Policy") or "")
    assert "frame-ancestors 'none'" in (resp.headers.get("Content-Security-Policy") or "")

    login_resp = client.post(
        "/auth/login", json={"username": "osa_officer", "password": "wrong"}
    )
    assert login_resp.headers.get("Cache-Control") == "no-store"

    # Staff queues and admin audit trails carry student PII as well.
    queue_resp = client.get("/offices/OSA/queue", auth=("osa_officer", "OsaPass!2025"))
    assert queue_resp.status_code == 200
    assert queue_resp.headers.get("Cache-Control") == "no-store"

    audit_resp = client.get("/admin/audit-logs", auth=("registrar_admin", "RegAdmin!2025"))
    assert audit_resp.status_code == 200
    assert audit_resp.headers.get("Cache-Control") == "no-store"

    # Public assets keep their cacheable policy.
    health_resp = client.get("/health")
    assert health_resp.headers.get("Cache-Control") != "no-store"

def test_demo_accounts_endpoint_respects_demo_mode(monkeypatch):
    from dataclasses import replace

    _clear_staff_password_env(monkeypatch)
    off_settings = replace(main_module.settings, DEMO_MODE=False)
    monkeypatch.setattr(main_module, "settings", off_settings)
    assert client.get("/auth/demo-accounts").status_code == 404

    on_settings = replace(main_module.settings, DEMO_MODE=True)
    monkeypatch.setattr(main_module, "settings", on_settings)
    ok = client.get("/auth/demo-accounts")
    assert ok.status_code == 200
    assert "osa_officer" in ok.json()["accounts"]

def test_health_exposes_demo_mode():
    resp = client.get("/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "healthy"
    assert isinstance(body["demo_mode"], bool)

def test_demo_mode_seeds_the_public_demo_passwords(monkeypatch, caplog):
    _clear_staff_password_env(monkeypatch)
    _wipe_staff_users()

    with caplog.at_level(logging.WARNING, logger="zenith.api"):
        _run_startup_seed(monkeypatch, demo_mode=True)

    users = _staff_users_by_name()
    assert set(users) == {
        "osa_officer",
        "library_staff",
        "accounting_staff",
        "registrar_admin",
    }
    assert verify_password("RegAdmin!2025", users["registrar_admin"].password_hash)
    assert users["registrar_admin"].is_admin is True
    assert "demo" in caplog.text.lower()

def test_production_mode_never_seeds_the_public_demo_passwords(monkeypatch, caplog):
    _clear_staff_password_env(monkeypatch)
    _wipe_staff_users()

    with caplog.at_level(logging.ERROR, logger="zenith.api"):
        _run_startup_seed(monkeypatch, demo_mode=False)

    # Safe failure: no staff accounts rather than accounts with published passwords.
    assert _staff_users_by_name() == {}
    assert "STAFF_PASSWORD_REGISTRAR_ADMIN" in caplog.text
    assert "NOT created" in caplog.text

def test_production_mode_seeds_only_the_configured_accounts(monkeypatch):
    _clear_staff_password_env(monkeypatch)
    monkeypatch.setenv("STAFF_PASSWORD_REGISTRAR_ADMIN", "ProdSecret!2026")
    _wipe_staff_users()

    _run_startup_seed(monkeypatch, demo_mode=False)

    users = _staff_users_by_name()
    assert set(users) == {"registrar_admin"}
    assert verify_password("ProdSecret!2026", users["registrar_admin"].password_hash)
    assert verify_password("RegAdmin!2025", users["registrar_admin"].password_hash) is False

def test_seeding_is_skipped_once_staff_accounts_exist(monkeypatch):
    _clear_staff_password_env(monkeypatch)
    monkeypatch.setattr(main_module, "engine", TEST_ENGINE)
    monkeypatch.setattr(main_module, "SessionLocal", TestingSessionLocal)
    monkeypatch.setattr(
        main_module, "settings", dataclasses.replace(settings, DEMO_MODE=False)
    )

    # The shared fixture already created staff users; seeding must not touch them.
    before = {name: user.password_hash for name, user in _staff_users_by_name().items()}
    main_module._seed_initial_staff()
    after = {name: user.password_hash for name, user in _staff_users_by_name().items()}
    assert after == before

def test_demo_accounts_never_expose_an_operator_password(monkeypatch):
    _clear_staff_password_env(monkeypatch)
    monkeypatch.setenv("STAFF_PASSWORD_REGISTRAR_ADMIN", "ProdSecret!2026")
    monkeypatch.setattr(
        main_module, "settings", dataclasses.replace(main_module.settings, DEMO_MODE=True)
    )

    resp = client.get("/auth/demo-accounts")

    assert resp.status_code == 200
    accounts = resp.json()["accounts"]
    assert "registrar_admin" not in accounts
    assert "ProdSecret!2026" not in json.dumps(accounts)
    assert accounts["osa_officer"] == "OsaPass!2025"

def test_startup_purges_expired_sessions_without_crashing(monkeypatch, caplog):
    now = datetime.now(timezone.utc)
    with TestingSessionLocal() as db:
        db.add(
            StaffSession(
                token="expired-session-token",
                username="osa_officer",
                created_at=now - timedelta(hours=9),
                expires_at=now - timedelta(hours=1),
            )
        )
        db.add(
            StaffSession(
                token="live-session-token",
                username="osa_officer",
                created_at=now,
                expires_at=now + timedelta(hours=1),
            )
        )
        db.commit()

    monkeypatch.setattr(main_module, "SessionLocal", TestingSessionLocal)

    with caplog.at_level(logging.INFO, logger="zenith.api"):
        main_module._cleanup_expired_sessions()

    with TestingSessionLocal() as db:
        remaining = [s.token for s in db.scalars(select(StaffSession)).all()]
    assert remaining == ["live-session-token"]
    assert "Purged 1 expired staff session(s)" in caplog.text

def test_startup_purge_is_quiet_when_nothing_expired(monkeypatch, caplog):
    monkeypatch.setattr(main_module, "SessionLocal", TestingSessionLocal)

    with caplog.at_level(logging.INFO, logger="zenith.api"):
        main_module._cleanup_expired_sessions()

    assert "Purged" not in caplog.text

def test_basic_auth_shares_the_login_lockout():
    """Bad passwords over HTTP Basic must lock the account out, like /auth/login."""
    for _ in range(main_module.login_lockout.max_failures):
        resp = client.get(
            "/offices/OSA/queue", auth=("osa_officer", "not-the-password")
        )
        assert resp.status_code == 401

    blocked = client.get("/offices/OSA/queue", auth=("osa_officer", "OsaPass!2025"))
    assert blocked.status_code == 429
    assert "Retry-After" in blocked.headers

    # Another account from the same address is unaffected.
    assert client.get(
        "/offices/LIBRARY/queue", auth=("library_staff", "LibPass!2025")
    ).status_code == 200

    # A cooldown, not a permanent block.
    main_module.login_lockout.reset()
    assert client.get(
        "/offices/OSA/queue", auth=("osa_officer", "OsaPass!2025")
    ).status_code == 200

def test_basic_auth_failure_limiter_stops_username_spraying(monkeypatch):
    monkeypatch.setattr(main_module.auth_failure_limiter, "max_requests", 4)

    statuses = [
        client.get("/offices/OSA/queue", auth=(f"ghost_{index}", "wrong")).status_code
        for index in range(5)
    ]

    assert statuses[:4] == [401, 401, 401, 401]
    assert statuses[4] == 429

def test_successful_basic_auth_is_never_throttled():
    """Only failures consume quota, so polling clients keep working."""
    for _ in range(12):
        assert client.get(
            "/offices/OSA/queue", auth=("osa_officer", "OsaPass!2025")
        ).status_code == 200

def test_verify_slip_is_rate_limited(monkeypatch):
    monkeypatch.setattr(main_module.inquiry_rate_limiter, "max_requests", 3)

    statuses = [
        client.post("/verify-slip", json={"token": "definitely-not-a-token"}).status_code
        for _ in range(4)
    ]

    assert statuses[:3] == [400, 400, 400]
    assert statuses[3] == 429

def test_verify_slip_does_not_echo_crypto_internals():
    resp = client.post("/verify-slip", json={"token": "definitely-not-a-token"})

    assert resp.status_code == 400
    assert resp.json()["detail"] == "Invalid or expired clearance slip token."
    assert "signature" not in resp.text.lower()
    assert "decode" not in resp.text.lower()

def test_unknown_student_returns_one_uniform_404():
    paths = (
        "/clearance/status/2025-99999",
        "/students/2025-99999/clearance",
        "/students/2025-99999/hold-summary",
    )

    for path in paths:
        resp = client.get(path, headers={"X-Identity-Factor": "SANTOS"})
        assert resp.status_code == 404, path
        assert resp.json() == {
            "detail": (
                "Student record not found. Check the Student ID and the registered "
                "institutional email or surname."
            )
        }, path
        # The submitted Student ID is never echoed back.
        assert "2025-99999" not in resp.text, path

def test_identity_factor_travels_in_a_header_not_the_query_string():
    # The old query-string form is gone, so the factor can no longer reach
    # access logs, browser history or Referer headers.
    legacy = client.get(
        "/students/2025-00001/clearance", params={"auth_factor": "DELA CRUZ"}
    )
    assert legacy.status_code == 404

    ok = client.get(
        "/students/2025-00001/clearance",
        headers={"X-Identity-Factor": "DELA CRUZ"},
    )
    assert ok.status_code == 200
    assert ok.json()["student_id"] == "2025-00001"
