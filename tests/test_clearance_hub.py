import asyncio
import dataclasses
import hashlib
import hmac
import json
import shutil
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
import defusedxml.ElementTree as ET
import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from core.database import Base, get_db
from core.config import JWT_SECRET_IS_EPHEMERAL, settings
from core.models import (
    Student,
    ClearanceRecord,
    IngestionRejectionLog,
    OfficeType,
    ClearanceStatus,
    StaffSession,
    StaffUser,
)
from core.schemas import LibraryBorrowerItem, AccountingCSVRow
from security.crypto import (
    hash_password,
    verify_password,
    verify_drop_file_manifest,
    generate_clearance_slip_token,
    decode_clearance_slip_token,
    compute_state_fingerprint,
    mask_student_id,
    SecurityError,
)
from security.identity import identity_challenge_matches
from services.holidays import (
    _fallback_holidays,
    _national_heroes_day,
    business_days_remaining,
    calculate_clearance_deadline,
    get_ph_holidays,
)
import services.holidays as holidays_module
import security.crypto as crypto_module
from importers.pipeline import (
    _parse_retry_after,
    _registrar_list_url,
    fetch_all_registrar_students,
    ingest_accounting_csv,
    ingest_library_xml,
    process_registrar_records,
    scan_drop_folder,
)
import importers.pipeline as pipeline_module
from api.main import app

TEST_ENGINE = create_engine(
    "sqlite:///:memory:",
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
)
TestingSessionLocal = sessionmaker(autocommit=False, autoflush=True, bind=TEST_ENGINE)


@pytest.fixture(autouse=True)
def setup_test_db():
    Base.metadata.create_all(bind=TEST_ENGINE)
    with TestingSessionLocal() as db:
        db.add_all(
            [
                StaffUser(
                    username="osa_officer",
                    password_hash=hash_password("OsaPass!2025"),
                    office=OfficeType.OSA,
                    is_admin=False,
                ),
                StaffUser(
                    username="library_staff",
                    password_hash=hash_password("LibPass!2025"),
                    office=OfficeType.LIBRARY,
                    is_admin=False,
                ),
                StaffUser(
                    username="registrar_admin",
                    password_hash=hash_password("RegAdmin!2025"),
                    office=OfficeType.REGISTRAR,
                    is_admin=True,
                ),
                Student(
                    student_id="2025-00001",
                    full_name="DELA CRUZ, Juan M.",
                    program_code="BSIT",
                    program_name="Bachelor of Science in Information Technology",
                    year_level=3,
                    email="juan@dnsc.edu.ph",
                    academic_status="ENROLLED",
                    is_enrolled=True,
                ),
            ]
        )
        for off in OfficeType:
            st = ClearanceStatus.CLEARED if off != OfficeType.OSA else ClearanceStatus.PENDING
            db.add(
                ClearanceRecord(
                    student_id="2025-00001",
                    office=off,
                    status=st,
                    remarks="Seeded status",
                    updated_by="SYSTEM_TEST",
                )
            )
        db.commit()
    yield
    Base.metadata.drop_all(bind=TEST_ENGINE)


def override_get_db():
    db = TestingSessionLocal()
    try:
        yield db
    finally:
        db.close()


app.dependency_overrides[get_db] = override_get_db
client = TestClient(app)


def test_password_hashing():
    hashed = hash_password("Secret123!")
    assert verify_password("Secret123!", hashed) is True
    assert verify_password("WrongPass", hashed) is False


def test_student_id_masking():
    assert mask_student_id("2026-29417") == "2026-***17"
    assert mask_student_id("123") == "***"


def test_hmac_manifest_verification(tmp_path: Path):
    payload_file = tmp_path / "sample.csv"
    payload_bytes = b"StudentNo,Name\n2025-00001,Test\n"
    payload_file.write_bytes(payload_bytes)
    sha256_hex = hashlib.sha256(payload_bytes).hexdigest()

    manifest_dict = {
        "file": "sample.csv",
        "source": "ACCOUNTING",
        "sha256": sha256_hex,
    }
    body = json.dumps(manifest_dict, sort_keys=True, separators=(",", ":")).encode("utf-8")
    sig = hmac.new(settings.STARTER_HMAC_KEY.encode("utf-8"), body, hashlib.sha256).hexdigest()
    manifest_dict["signature"] = sig

    manifest_file = tmp_path / "sample.csv.manifest.json"
    manifest_file.write_text(json.dumps(manifest_dict), encoding="utf-8")

    verified = verify_drop_file_manifest(payload_file, manifest_file)
    assert verified == payload_bytes

    payload_file.write_bytes(b"TAMPERED")
    with pytest.raises(SecurityError):
        verify_drop_file_manifest(payload_file, manifest_file)


def test_clearance_slip_jwt_and_fingerprint():
    fp = compute_state_fingerprint([("REGISTRAR", "CLEARED", "2025-01-01T00:00:00Z")])
    token = generate_clearance_slip_token("2025-00001", "DELA CRUZ, Juan M.", "BSIT", fp)
    decoded = decode_clearance_slip_token(token)
    assert decoded["sub"] == "2025-00001"
    assert decoded["fp"] == fp


def test_ph_business_day_calculation():
    start = date(2026, 12, 21)
    deadline = asyncio.run(calculate_clearance_deadline(start, business_days=10))
    assert deadline > date(2027, 1, 4)
    assert deadline.weekday() < 5


def test_trap_library_negative_fines():
    with pytest.raises(ValueError):
        LibraryBorrowerItem.model_validate(
            {
                "card": "LIB-0029",
                "name": "SANTOS, Maria L.",
                "student_no": "2025-00001",
                "program": "BSIT",
                "year_level": 2,
                "last_borrowed": "10/15/2026",
                "unreturned_books": 0,
                "unpaid_fines": "-50.00",
            }
        )


def test_trap_library_invalid_date():
    with pytest.raises(ValueError, match="Impossible or invalid calendar date"):
        LibraryBorrowerItem.model_validate(
            {
                "card": "LIB-0028",
                "name": "REYES, Pedro K.",
                "student_no": "2025-00001",
                "program": "BSIT",
                "year_level": 2,
                "last_borrowed": "31/09/2026",
                "unreturned_books": 0,
                "unpaid_fines": "0.00",
            }
        )


def test_trap_library_unknown_program_bshm():
    with pytest.raises(ValueError, match="Unknown academic program code"):
        LibraryBorrowerItem.model_validate(
            {
                "card": "LIB-0028",
                "name": "REYES, Pedro K.",
                "student_no": "2025-00001",
                "program": "BSHM",
                "year_level": 2,
                "last_borrowed": "09/15/2026",
                "unreturned_books": 0,
                "unpaid_fines": "0.00",
            }
        )


def test_trap_library_malformed_student_id():
    with pytest.raises(ValueError, match="Malformed library student number"):
        LibraryBorrowerItem.model_validate(
            {
                "card": "LIB-0027",
                "name": "GARCIA, Ana P.",
                "student_no": "2025-001",
                "program": "BSIT",
                "year_level": 1,
                "last_borrowed": "09/15/2026",
                "unreturned_books": 0,
                "unpaid_fines": "0.00",
            }
        )


def test_trap_library_non_comma_name():
    with pytest.raises(ValueError, match="Name not in 'LAST, First M.' format"):
        LibraryBorrowerItem.model_validate(
            {
                "card": "LIB-0026",
                "name": "Juan Dela Cruz",
                "student_no": "2025-00001",
                "program": "BSIT",
                "year_level": 1,
                "last_borrowed": "09/15/2026",
                "unreturned_books": 0,
                "unpaid_fines": "0.00",
            }
        )


def test_trap_accounting_non_numeric_and_month13():
    with pytest.raises(ValueError, match="Non-numeric currency amount"):
        AccountingCSVRow.model_validate(
            {
                "StudentNo": "2024-45481",
                "Name": "DELA CRUZ, Juan",
                "Term": "2026-1",
                "Assessed": "12,500.00",
                "Paid": "TEN THOUSAND",
                "Balance": "2,500.00",
                "LastPaymentDate": "2026-10-01",
            }
        )

    with pytest.raises(ValueError, match="Invalid ISO date format"):
        AccountingCSVRow.model_validate(
            {
                "StudentNo": "2024-45481",
                "Name": "DELA CRUZ, Juan",
                "Term": "2026-1",
                "Assessed": "12,500.00",
                "Paid": "10,000.00",
                "Balance": "2,500.00",
                "LastPaymentDate": "2026-13-01",
            }
        )


def test_trap_accounting_missing_amounts_rejected():
    base = {
        "StudentNo": "2024-45481",
        "Name": "DELA CRUZ, Juan",
        "Term": "2026-1",
        "Assessed": "12,500.00",
        "Paid": "10,000.00",
        "Balance": "2,500.00",
        "LastPaymentDate": "2026-10-01",
    }
    for field in ("Assessed", "Paid", "Balance"):
        missing = {k: v for k, v in base.items() if k != field}
        with pytest.raises(ValueError, match=f"Missing required currency amount in {field}"):
            AccountingCSVRow.model_validate(missing)

        blank = dict(base, **{field: "   "})
        with pytest.raises(ValueError, match=f"Missing required currency amount in {field}"):
            AccountingCSVRow.model_validate(blank)


def test_rbac_cross_office_sign_off_forbidden():
    resp = client.post(
        "/offices/LIBRARY/sign-off",
        json={"student_id": "2025-00001", "status": "CLEARED", "remarks": "Attempted override"},
        auth=("osa_officer", "OsaPass!2025"),
    )
    assert resp.status_code == 403


def test_authorized_sign_off_and_reports():
    resp = client.post(
        "/offices/OSA/sign-off",
        json={"student_id": "2025-00001", "status": "CLEARED", "remarks": "Cleared by OSA"},
        auth=("osa_officer", "OsaPass!2025"),
    )
    assert resp.status_code == 200

    rep_json = client.get("/reports/registrar?format=json", auth=("registrar_admin", "RegAdmin!2025"))
    assert rep_json.status_code == 200
    assert rep_json.json()["records"][0]["fully_cleared"] is True

    rep_csv = client.get("/reports/registrar?format=csv", auth=("registrar_admin", "RegAdmin!2025"))
    assert rep_csv.status_code == 200
    assert "text/csv" in rep_csv.headers["content-type"]


def test_registrar_xml_report_export():
    rep_xml = client.get("/reports/registrar?format=xml", auth=("registrar_admin", "RegAdmin!2025"))
    assert rep_xml.status_code == 200
    assert "application/xml" in rep_xml.headers["content-type"]
    root = ET.fromstring(rep_xml.text)
    assert root.tag == "ClearanceReport"
    student_elem = root.find("./Student")
    assert student_elem is not None
    assert student_elem.attrib.get("id") == "2025-00001"
    assert student_elem.attrib.get("masked") == "2025-***01"


def test_full_clearance_slip_and_revocation():
    client.post(
        "/offices/OSA/sign-off",
        json={"student_id": "2025-00001", "status": "CLEARED", "remarks": "All good"},
        auth=("osa_officer", "OsaPass!2025"),
    )
    inq = client.get(
        "/students/2025-00001/clearance", params={"auth_factor": "DELA CRUZ"}
    )
    assert inq.status_code == 200
    data = inq.json()
    assert data["is_fully_cleared"] is True
    token = data["clearance_slip_token"]
    assert token is not None

    ver = client.post("/verify-slip", json={"token": token})
    assert ver.status_code == 200
    assert ver.json()["valid"] is True

    client.post(
        "/offices/OSA/sign-off",
        json={"student_id": "2025-00001", "status": "HOLD", "remarks": "Violation found"},
        auth=("osa_officer", "OsaPass!2025"),
    )
    ver_revoked = client.post("/verify-slip", json={"token": token})
    assert ver_revoked.status_code == 409


def test_loa_student_registrar_hold():
    with TestingSessionLocal() as db:
        stats = process_registrar_records(
            db,
            [
                {
                    "student_id": "2025-00002",
                    "last_name": "LOPEZ",
                    "first_name": "Carlos",
                    "middle_initial": "D",
                    "program": "IT",
                    "year_level": 2,
                    "status": "LOA",
                }
            ],
        )
        assert stats["processed"] == 1
    resp = client.get(
        "/students/2025-00002/clearance", params={"auth_factor": "LOPEZ"}
    )
    assert resp.status_code == 200
    reg_office = [o for o in resp.json()["offices"] if o["office"] == "REGISTRAR"][0]
    assert reg_office["status"] == "HOLD"
    assert "LOA" in reg_office["remarks"]


def test_student_hold_summary_endpoint():
    resp = client.get(
        "/students/2025-00001/hold-summary", params={"auth_factor": "juan@dnsc.edu.ph"}
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["masked_id"] == "2025-***01"
    assert body["pending_count"] == 1


def test_office_queue_endpoint():
    resp = client.get("/offices/OSA/queue", auth=("osa_officer", "OsaPass!2025"))
    assert resp.status_code == 200
    assert resp.json()["count"] == 1

    forbidden = client.get("/offices/ACCOUNTING/queue", auth=("osa_officer", "OsaPass!2025"))
    assert forbidden.status_code == 403


def test_admin_masked_audit_logs():
    resp = client.get("/admin/audit-logs", auth=("registrar_admin", "RegAdmin!2025"))
    assert resp.status_code == 200
    trail = resp.json()["clearance_audit_trail"]
    assert len(trail) > 0
    assert trail[0]["masked_student_id"] == "2025-***01"


def test_health_check_endpoint():
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "healthy"


def test_library_multi_card_aggregation(tmp_path: Path):
    xml_content = b"""<?xml version="1.0" encoding="UTF-8"?>
    <libraryExport>
        <borrower card="LIB-0001">
            <name>DELA CRUZ, Juan M.</name>
            <studentNo>2025-00001</studentNo>
            <program>BSIT</program>
            <yearLevel>3</yearLevel>
            <lastBorrowed>10/10/2026</lastBorrowed>
            <unreturnedBooks>0</unreturnedBooks>
            <unpaidFines>0.00</unpaidFines>
        </borrower>
        <borrower card="LIB-0099">
            <name>DELA CRUZ, Juan M.</name>
            <studentNo>2025-00001</studentNo>
            <program>BSIT</program>
            <yearLevel>3</yearLevel>
            <lastBorrowed>10/12/2026</lastBorrowed>
            <unreturnedBooks>1</unreturnedBooks>
            <unpaidFines>25.00</unpaidFines>
        </borrower>
    </libraryExport>"""
    xml_file = tmp_path / "lib.xml"
    xml_file.write_bytes(xml_content)
    sha256_hex = hashlib.sha256(xml_content).hexdigest()
    manifest_dict = {"file": "lib.xml", "source": "LIBRARY", "sha256": sha256_hex}
    body = json.dumps(manifest_dict, sort_keys=True, separators=(",", ":")).encode("utf-8")
    manifest_dict["signature"] = hmac.new(settings.STARTER_HMAC_KEY.encode("utf-8"), body, hashlib.sha256).hexdigest()
    manifest_file = tmp_path / "lib.xml.manifest.json"
    manifest_file.write_text(json.dumps(manifest_dict), encoding="utf-8")

    with TestingSessionLocal() as db:
        stats = ingest_library_xml(db, xml_file, manifest_file)
        assert stats["processed"] == 1

    resp = client.get(
        "/students/2025-00001/clearance", params={"auth_factor": "DELA CRUZ"}
    )
    lib_off = [o for o in resp.json()["offices"] if o["office"] == "LIBRARY"][0]
    assert lib_off["status"] == "HOLD"
    assert "LIB-0001, LIB-0099" in lib_off["remarks"]


def test_ghost_student_rejected(tmp_path: Path):
    xml_content = b"""<?xml version="1.0" encoding="UTF-8"?>
    <libraryExport>
        <borrower card="LIB-0050">
            <name>GHOST, Student A.</name>
            <studentNo>2023-55555</studentNo>
            <program>BSIT</program>
            <yearLevel>1</yearLevel>
            <lastBorrowed>10/10/2026</lastBorrowed>
            <unreturnedBooks>0</unreturnedBooks>
            <unpaidFines>0.00</unpaidFines>
        </borrower>
    </libraryExport>"""
    xml_file = tmp_path / "ghost.xml"
    xml_file.write_bytes(xml_content)
    sha256_hex = hashlib.sha256(xml_content).hexdigest()
    manifest_dict = {"file": "ghost.xml", "source": "LIBRARY", "sha256": sha256_hex}
    body = json.dumps(manifest_dict, sort_keys=True, separators=(",", ":")).encode("utf-8")
    manifest_dict["signature"] = hmac.new(settings.STARTER_HMAC_KEY.encode("utf-8"), body, hashlib.sha256).hexdigest()
    manifest_file = tmp_path / "ghost.xml.manifest.json"
    manifest_file.write_text(json.dumps(manifest_dict), encoding="utf-8")

    with TestingSessionLocal() as db:
        stats = ingest_library_xml(db, xml_file, manifest_file)
        assert stats["processed"] == 0
        assert stats["rejected"] == 1


# ---------------------------------------------------------------------------
# Security, privacy, and robustness regressions
# ---------------------------------------------------------------------------

def _sample_student() -> Student:
    return Student(
        student_id="2025-00001",
        full_name="DELA CRUZ, Juan M.",
        program_code="BSIT",
        program_name="Bachelor of Science in Information Technology",
        year_level=3,
        email="juan@dnsc.edu.ph",
        academic_status="ENROLLED",
        is_enrolled=True,
    )


def _signed_file(directory: Path, filename: str, content: bytes, source: str) -> tuple[Path, Path]:
    payload = directory / filename
    payload.write_bytes(content)
    manifest_body = {
        "file": filename,
        "source": source,
        "sha256": hashlib.sha256(content).hexdigest(),
    }
    canonical = json.dumps(manifest_body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    manifest_body["signature"] = hmac.new(
        settings.STARTER_HMAC_KEY.encode("utf-8"), canonical, hashlib.sha256
    ).hexdigest()
    manifest_path = directory / f"{filename}.manifest.json"
    manifest_path.write_text(json.dumps(manifest_body), encoding="utf-8")
    return payload, manifest_path


def test_identity_challenge_exact_match_only():
    student = _sample_student()
    assert identity_challenge_matches(student, "juan@dnsc.edu.ph") is True
    assert identity_challenge_matches(student, "DELA CRUZ") is True
    assert identity_challenge_matches(student, "dela cruz") is True
    assert identity_challenge_matches(student, "DELA CRUZ, Juan M.") is True
    # A single character, a fragment, or a first name must not be enough.
    assert identity_challenge_matches(student, "a") is False
    assert identity_challenge_matches(student, "juan") is False
    assert identity_challenge_matches(student, "cruz") is False
    assert identity_challenge_matches(student, "") is False
    assert identity_challenge_matches(student, None) is False


def test_student_inquiry_requires_identity_factor():
    assert client.get("/students/2025-00001/clearance").status_code == 401
    bypass = client.get("/students/2025-00001/clearance", params={"auth_factor": "a"})
    assert bypass.status_code == 401
    ok = client.get("/students/2025-00001/clearance", params={"auth_factor": "DELA CRUZ"})
    assert ok.status_code == 200
    assert ok.json()["student_id"] == "2025-00001"


def test_clearance_status_requires_identity_factor():
    assert client.get("/clearance/status/2025-00001").status_code == 401
    assert client.get(
        "/clearance/status/2025-00001", params={"auth_factor": "x"}
    ).status_code == 401
    ok = client.get(
        "/clearance/status/2025-00001", params={"auth_factor": "juan@dnsc.edu.ph"}
    )
    assert ok.status_code == 200


def test_hold_summary_requires_identity_factor():
    assert client.get("/students/2025-00001/hold-summary").status_code == 401
    ok = client.get(
        "/students/2025-00001/hold-summary", params={"auth_factor": "DELA CRUZ"}
    )
    assert ok.status_code == 200


def test_reports_require_staff_authentication():
    assert client.get("/reports/registrar?format=json").status_code == 401
    forbidden = client.get(
        "/reports/registrar?format=json", auth=("osa_officer", "OsaPass!2025")
    )
    assert forbidden.status_code == 403
    ok = client.get(
        "/reports/registrar?format=json", auth=("registrar_admin", "RegAdmin!2025")
    )
    assert ok.status_code == 200


def test_sign_off_hold_reports_hold_status():
    resp = client.post(
        "/offices/OSA/sign-off",
        json={"student_id": "2025-00001", "status": "HOLD", "remarks": "Disciplinary hold"},
        auth=("osa_officer", "OsaPass!2025"),
    )
    assert resp.status_code == 200
    assert resp.json()["new_status"] == "HOLD"

    # A hold placed without remarks must not be recorded as "cleared".
    resp2 = client.post(
        "/offices/OSA/sign-off",
        json={"student_id": "2025-00001", "status": "HOLD"},
        auth=("osa_officer", "OsaPass!2025"),
    )
    assert resp2.status_code == 200
    assert "Cleared" not in (resp2.json().get("remarks") or "")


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
            token="expired-token",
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


def test_academic_period_derivation():
    from api.main import _academic_period

    assert _academic_period(date(2026, 8, 15)) == ("2026-2027", "First Semester")
    assert _academic_period(date(2026, 12, 1)) == ("2026-2027", "Second Semester")
    assert _academic_period(date(2027, 1, 15)) == ("2026-2027", "Second Semester")
    assert _academic_period(date(2027, 4, 15)) == ("2026-2027", "Summer Term")
    assert _academic_period(date(2027, 6, 1)) == ("2027-2028", "First Semester")


def test_verify_slip_rejects_token_without_subject():
    import jwt as pyjwt

    now = int(datetime.now(timezone.utc).timestamp())
    token = pyjwt.encode(
        {"iat": now, "exp": now + 3600, "iss": "DNSC_ECLEARANCE_HUB"},
        settings.JWT_SECRET_KEY,
        algorithm=settings.JWT_ALGORITHM,
    )
    resp = client.post("/verify-slip", json={"token": token})
    assert resp.status_code == 400


def test_queue_amount_due_is_numeric():
    resp = client.get("/offices/OSA/queue", auth=("osa_officer", "OsaPass!2025"))
    assert resp.status_code == 200
    for item in resp.json()["items"]:
        assert isinstance(item["amount_due"], (int, float))


def test_verify_slip_is_post_only():
    token = generate_clearance_slip_token("2025-00001", "DELA CRUZ, Juan M.", "BSIT", "fp")
    assert client.get(f"/verify-slip?token={token}").status_code == 405
    assert client.post("/verify-slip", json={"token": token}).status_code in (400, 409)


def test_default_jwt_secret_is_not_the_public_hash():
    # The old default was SHA-256("test"), which anyone could use to forge slips.
    assert settings.JWT_SECRET_KEY != (
        "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
    )


def test_jwt_expiration_uses_configured_days():
    token = generate_clearance_slip_token("2025-00001", "DELA CRUZ, Juan M.", "BSIT", "fp")
    claims = decode_clearance_slip_token(token)
    assert claims["exp"] - claims["iat"] == settings.JWT_EXPIRATION_DAYS * 86400


# ---------------------------------------------------------------------------
# Drop-folder integrity
# ---------------------------------------------------------------------------

def _use_demo_hmac_key(monkeypatch) -> None:
    """Keep starter-kit tests independent of any local .env overrides."""
    monkeypatch.setattr(
        crypto_module,
        "settings",
        dataclasses.replace(
            settings, STARTER_HMAC_KEY="it312-starter-demo-key-change-me"
        ),
    )


def test_starter_kit_drop_manifests_verify(monkeypatch):
    _use_demo_hmac_key(monkeypatch)
    drop_dir = (
        Path(__file__).resolve().parent.parent
        / "IT312_Final_Project_Starter_Kit"
        / "drop_folder"
    )
    for name in ("library_export_2026-11-20.xml", "accounting_balances_2026-11-20.csv"):
        payload = drop_dir / name
        manifest = drop_dir / f"{name}.manifest.json"
        assert payload.exists() and manifest.exists()
        assert verify_drop_file_manifest(payload, manifest) == payload.read_bytes()


def test_starter_kit_drop_folder_ingests_end_to_end(tmp_path: Path, monkeypatch):
    _use_demo_hmac_key(monkeypatch)
    repo_root = Path(__file__).resolve().parent.parent
    src = repo_root / "IT312_Final_Project_Starter_Kit" / "drop_folder"
    for f in src.iterdir():
        if f.is_file():
            shutil.copy(f, tmp_path / f.name)

    monkeypatch.setattr(
        pipeline_module,
        "settings",
        dataclasses.replace(settings, DROP_FOLDER_PATH=str(tmp_path)),
    )

    students = json.loads(
        (repo_root / "IT312_Final_Project_Starter_Kit" / "registrar_students.json").read_text()
    )["students"]
    with TestingSessionLocal() as db:
        process_registrar_records(db, students)
        stats = scan_drop_folder(db)

    accounting = stats["accounting_balances_2026-11-20.csv"]
    # 40 of 42 rows match the golden record; the other 2 are deliberate traps.
    assert accounting["processed"] > 0
    # The previously broken CSV must no longer be quarantined.
    assert not (tmp_path / "quarantine" / "accounting_balances_2026-11-20.csv").exists()
    assert (tmp_path / "processed" / "accounting_balances_2026-11-20.csv").exists()


def test_tampered_drop_is_quarantined(tmp_path: Path, monkeypatch):
    payload, _manifest = _signed_file(
        tmp_path, "bad.csv", b"StudentNo,Name\n2025-0001,X\n", "accounting"
    )
    payload.write_bytes(b"StudentNo,Name\n2025-0001,TAMPERED\n")

    monkeypatch.setattr(
        pipeline_module,
        "settings",
        dataclasses.replace(settings, DROP_FOLDER_PATH=str(tmp_path)),
    )
    with TestingSessionLocal() as db:
        stats = scan_drop_folder(db)
        reasons = [r.reason for r in db.query(IngestionRejectionLog).all()]

    assert stats["bad.csv"] == {"processed": 0, "rejected": 1}
    assert any("REJECTED" in r for r in reasons)
    assert (tmp_path / "quarantine" / "bad.csv").exists()


def test_accounting_csv_ingestion_marks_balance_holds(tmp_path: Path):
    csv_content = (
        b"StudentNo,Name,Term,Assessed,Paid,Balance,LastPaymentDate\n"
        b"2025-00001,\"Dela Cruz, Juan M.\",1S 2026-2027,\"9,200.00\",\"9,200.00\",0.00,2026-09-11\n"
        b"2025-00001,\"Dela Cruz, Juan M.\",1S 2026-2027,\"9,200.00\",\"8,000.00\",\"1,000.00\",2026-09-11\n"
    )
    payload, manifest = _signed_file(tmp_path, "acc.csv", csv_content, "accounting")
    with TestingSessionLocal() as db:
        stats = ingest_accounting_csv(db, payload, manifest)
        assert stats["processed"] == 2
        rec = db.scalar(
            select(ClearanceRecord).where(ClearanceRecord.office == OfficeType.ACCOUNTING)
        )
        assert rec.status == ClearanceStatus.HOLD
        assert "1000.00" in (rec.remarks or "")


def test_unsigned_drop_is_logged(tmp_path: Path, monkeypatch):
    (tmp_path / "orphan.csv").write_text("StudentNo,Name\n", encoding="utf-8")
    monkeypatch.setattr(
        pipeline_module,
        "settings",
        dataclasses.replace(settings, DROP_FOLDER_PATH=str(tmp_path)),
    )
    with TestingSessionLocal() as db:
        stats = scan_drop_folder(db)
        reasons = [r.reason for r in db.query(IngestionRejectionLog).all()]
    assert stats == {}
    assert any("Missing HMAC manifest" in r for r in reasons)


# ---------------------------------------------------------------------------
# Registrar client behaviour
# ---------------------------------------------------------------------------

class _FakeResponse:
    def __init__(self, status_code, payload=None, headers=None):
        self.status_code = status_code
        self._payload = payload or {}
        self.headers = headers or {}

    def raise_for_status(self):
        if self.status_code >= 400:
            raise httpx.HTTPStatusError("error", request=None, response=None)

    def json(self):
        return self._payload


class _Always503Client:
    def __init__(self, *args, **kwargs):
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False

    async def get(self, url, headers=None):
        return _FakeResponse(503, {"error": "busy"}, {"Retry-After": "1"})


def test_registrar_client_raises_after_retries_exhausted(monkeypatch):
    async def _no_sleep(_seconds):
        return None

    monkeypatch.setattr(pipeline_module.asyncio, "sleep", _no_sleep)
    monkeypatch.setattr(pipeline_module.httpx, "AsyncClient", _Always503Client)
    with pytest.raises(RuntimeError, match="unavailable after"):
        asyncio.run(fetch_all_registrar_students())


class _PaginatedClient:
    def __init__(self, *args, **kwargs):
        self.calls = 0

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False

    async def get(self, url, headers=None):
        self.calls += 1
        if self.calls == 1:
            return _FakeResponse(
                200, {"data": [{"student_id": "2025-00001"}], "has_next": True}
            )
        return _FakeResponse(
            200, {"data": [{"student_id": "2025-00002"}], "has_next": False}
        )


def test_registrar_client_follows_pagination(monkeypatch):
    monkeypatch.setattr(pipeline_module.httpx, "AsyncClient", _PaginatedClient)
    data = asyncio.run(fetch_all_registrar_students())
    assert [d["student_id"] for d in data] == ["2025-00001", "2025-00002"]


class _EndlessNextClient:
    def __init__(self, *args, **kwargs):
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False

    async def get(self, url, headers=None):
        return _FakeResponse(
            200, {"data": [{"student_id": "2025-00001"}], "has_next": True}
        )


def test_registrar_client_guards_against_infinite_pagination(monkeypatch):
    monkeypatch.setattr(pipeline_module.httpx, "AsyncClient", _EndlessNextClient)
    with pytest.raises(RuntimeError, match="pagination exceeded"):
        asyncio.run(fetch_all_registrar_students())


def test_retry_after_parsing():
    assert _parse_retry_after(None) == 2
    assert _parse_retry_after("5") == 5
    assert _parse_retry_after("9999") == 60
    assert _parse_retry_after("not-a-date") == 2
    assert _parse_retry_after("Wed, 21 Oct 2015 07:28:00 GMT") >= 1


def test_registrar_url_normalization(monkeypatch):
    monkeypatch.setattr(
        pipeline_module,
        "settings",
        dataclasses.replace(settings, REGISTRAR_API_URL="http://127.0.0.1:8001"),
    )
    assert _registrar_list_url() == "http://127.0.0.1:8001/api/v1/students"
    monkeypatch.setattr(
        pipeline_module,
        "settings",
        dataclasses.replace(
            settings, REGISTRAR_API_URL="http://127.0.0.1:8001/api/v1/students"
        ),
    )
    assert _registrar_list_url() == "http://127.0.0.1:8001/api/v1/students"


# ---------------------------------------------------------------------------
# Holiday engine
# ---------------------------------------------------------------------------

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


# ---------------------------------------------------------------------------
# Admin reporting
# ---------------------------------------------------------------------------

def test_trigger_import_reports_actual_processed_counts(monkeypatch):
    async def _fake_fetch():
        return [{
            "student_id": "2025-00001",
            "last_name": "Dela Cruz",
            "first_name": "Juan",
            "middle_initial": "M.",
            "program_code": "BSIT",
            "program_name": "BSIT",
            "year_level": 3,
            "status": "ENROLLED",
        }]

    def _fake_scan(db):
        return {
            "library_batch.xml": {"processed": 3, "rejected": 1},
            "accounting_batch.csv": {"processed": 2, "rejected": 0},
        }

    monkeypatch.setattr("api.main.fetch_all_registrar_students", _fake_fetch)
    monkeypatch.setattr("api.main.scan_drop_folder", _fake_scan)

    resp = client.post(
        "/admin/trigger-import?poll_registrar=true",
        auth=("registrar_admin", "RegAdmin!2025"),
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["registrar"]["synced"] == 1
    assert body["registrar"]["rejected_count"] == 0
    assert body["library"]["records_processed"] == 3
    assert body["library"]["rejected"] == 1
    assert body["accounting"]["records_processed"] == 2


def test_registrar_outage_does_not_abort_drop_scan(monkeypatch):
    async def _boom():
        raise RuntimeError("All connection attempts failed")

    def _fake_scan(db):
        return {"library_batch.xml": {"processed": 1, "rejected": 0}}

    monkeypatch.setattr("api.main.fetch_all_registrar_students", _boom)
    monkeypatch.setattr("api.main.scan_drop_folder", _fake_scan)

    resp = client.post(
        "/admin/trigger-import?poll_registrar=true",
        auth=("registrar_admin", "RegAdmin!2025"),
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["registrar"]["error"] == "All connection attempts failed"
    assert body["registrar"]["imported_count"] == 0
    # The department drop scan must still have run.
    assert body["library"]["records_processed"] == 1


def test_poll_registrar_false_skips_upstream(monkeypatch):
    async def _boom():
        raise AssertionError("registrar must not be contacted")

    monkeypatch.setattr("api.main.fetch_all_registrar_students", _boom)

    resp = client.post(
        "/admin/trigger-import?poll_registrar=false",
        auth=("registrar_admin", "RegAdmin!2025"),
    )
    assert resp.status_code == 200
    assert resp.json()["registrar"]["skipped"] is True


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


def test_demo_accounts_endpoint_respects_demo_mode(monkeypatch):
    import api.main as main_module
    from dataclasses import replace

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


def test_csv_report_neutralizes_formula_injection():
    with TestingSessionLocal() as db:
        db.add(Student(
            student_id="2025-00099",
            full_name="=cmd|' /C calc'!A0, Evil",
            program_code="BSIT",
            program_name="BSIT",
            year_level=1,
            academic_status="ENROLLED",
            is_enrolled=True,
        ))
        db.commit()

    resp = client.get(
        "/reports/registrar?format=csv", auth=("registrar_admin", "RegAdmin!2025")
    )
    assert resp.status_code == 200
    assert "'=cmd" in resp.text
