from datetime import date
import defusedxml.ElementTree as ET

from core.models import (
    Student,
    ClearanceRecord,
    OfficeType,
    ClearanceStatus,
)
from security.crypto import (
    generate_clearance_slip_token,
)

from support import (
    TestingSessionLocal,
    _slip_identity,
    client,
)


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
        "/students/2025-00001/clearance", headers={"X-Identity-Factor": "DELA CRUZ"}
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

def test_partial_office_records_never_issue_a_clearance_token():
    """A slip may only be minted from a complete four-office snapshot."""
    with TestingSessionLocal() as db:
        db.add(
            Student(
                student_id="2025-00077",
                full_name="SANTOS, Rita L.",
                program_code="BSIT",
                program_name="Bachelor of Science in Information Technology",
                year_level=2,
                email="rita@dnsc.edu.ph",
                academic_status="ENROLLED",
                is_enrolled=True,
            )
        )
        # Only the Registrar has reported; the other three offices have no row.
        db.add(
            ClearanceRecord(
                student_id="2025-00077",
                office=OfficeType.REGISTRAR,
                status=ClearanceStatus.CLEARED,
                remarks="Cleared by Registrar",
                updated_by="SYSTEM_TEST",
            )
        )
        db.commit()

    status_resp = client.get(
        "/clearance/status/2025-00077", headers={"X-Identity-Factor": "SANTOS"}
    )
    assert status_resp.status_code == 200
    body = status_resp.json()
    assert body["is_cleared"] is False
    assert body["is_fully_cleared"] is False
    assert body["status"] == "PENDING_HOLDS"
    assert body["clearance_token"] is None
    assert body["clearance_slip_token"] is None
    assert {office["office"]: office["status"] for office in body["offices"]} == {
        "REGISTRAR": "CLEARED",
        "LIBRARY": "PENDING",
        "ACCOUNTING": "PENDING",
        "OSA": "PENDING",
    }

    # The per-student endpoint must agree with the status endpoint.
    students_resp = client.get(
        "/students/2025-00077/clearance", headers={"X-Identity-Factor": "SANTOS"}
    )
    assert students_resp.status_code == 200
    assert students_resp.json()["is_cleared"] is False
    assert students_resp.json()["clearance_slip_token"] is None

def test_clearance_status_and_student_endpoints_agree_when_fully_cleared():
    with TestingSessionLocal() as db:
        db.add(
            Student(
                student_id="2025-00078",
                full_name="TAN, Benjie R.",
                program_code="BSIT",
                program_name="Bachelor of Science in Information Technology",
                year_level=4,
                email="benjie@dnsc.edu.ph",
                academic_status="ENROLLED",
                is_enrolled=True,
            )
        )
        for office in OfficeType:
            db.add(
                ClearanceRecord(
                    student_id="2025-00078",
                    office=office,
                    status=ClearanceStatus.CLEARED,
                    remarks="Cleared by office",
                    updated_by="SYSTEM_TEST",
                )
            )
        db.commit()

    status_body = client.get(
        "/clearance/status/2025-00078", headers={"X-Identity-Factor": "TAN"}
    ).json()
    student_body = client.get(
        "/students/2025-00078/clearance", headers={"X-Identity-Factor": "TAN"}
    ).json()

    assert status_body["is_cleared"] is True
    assert student_body["is_cleared"] is True
    assert status_body["clearance_token"]
    assert student_body["clearance_slip_token"]
    assert _slip_identity(status_body["clearance_token"]) == _slip_identity(
        student_body["clearance_slip_token"]
    )
    assert client.post(
        "/verify-slip", json={"token": status_body["clearance_token"]}
    ).status_code == 200

def test_student_hold_summary_endpoint():
    resp = client.get(
        "/students/2025-00001/hold-summary", headers={"X-Identity-Factor": "juan@dnsc.edu.ph"}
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

def test_academic_period_derivation():
    from api.main import _academic_period

    assert _academic_period(date(2026, 8, 15)) == ("2026-2027", "First Semester")
    assert _academic_period(date(2026, 12, 1)) == ("2026-2027", "Second Semester")
    assert _academic_period(date(2027, 1, 15)) == ("2026-2027", "Second Semester")
    assert _academic_period(date(2027, 4, 15)) == ("2026-2027", "Summer Term")
    assert _academic_period(date(2027, 6, 1)) == ("2027-2028", "First Semester")

def test_queue_amount_due_is_numeric():
    resp = client.get("/offices/OSA/queue", auth=("osa_officer", "OsaPass!2025"))
    assert resp.status_code == 200
    for item in resp.json()["items"]:
        assert isinstance(item["amount_due"], (int, float))

def test_verify_slip_is_post_only():
    token = generate_clearance_slip_token("2025-00001", "DELA CRUZ, Juan M.", "BSIT", "fp")
    assert client.get(f"/verify-slip?token={token}").status_code == 405
    assert client.post("/verify-slip", json={"token": token}).status_code in (400, 409)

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
    # The upstream detail goes to the server log, not to the HTTP response.
    assert body["registrar"]["error"] == "Registrar sync failed; see server logs."
    assert "All connection attempts failed" not in resp.text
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

def test_status_and_student_endpoints_report_the_same_state():
    """Endpoint parity: the two public views of one record must never disagree."""
    headers = {"X-Identity-Factor": "DELA CRUZ"}
    status_body = client.get("/clearance/status/2025-00001", headers=headers).json()
    student_body = client.get("/students/2025-00001/clearance", headers=headers).json()

    assert status_body["student_id"] == student_body["student_id"]
    assert status_body["is_cleared"] == student_body["is_cleared"]
    assert status_body["is_fully_cleared"] == student_body["is_fully_cleared"]
    # No slip while a hold is pending: both views must agree on that too.
    status_token = status_body["clearance_token"]
    student_token = student_body["clearance_slip_token"]
    assert (status_token is None) == (student_token is None)
    if status_token:
        assert _slip_identity(status_token) == _slip_identity(student_token)
    assert status_body["clearance_deadline"] == student_body["clearance_deadline"]

    status_offices = {view["office"]: view["status"] for view in status_body["offices"]}
    student_offices = {view["office"]: view["status"] for view in student_body["offices"]}
    assert status_offices == student_offices

def test_status_and_student_tokens_stay_equal_once_fully_cleared():
    headers = {"X-Identity-Factor": "SANTOS"}
    with TestingSessionLocal() as db:
        db.add(
            Student(
                student_id="2025-00091",
                full_name="SANTOS, Liza P.",
                program_code="BSIT",
                program_name="BS Information Technology",
                year_level=4,
                email="liza@dnsc.edu.ph",
                academic_status="ENROLLED",
                is_enrolled=True,
            )
        )
        for office in OfficeType:
            db.add(
                ClearanceRecord(
                    student_id="2025-00091",
                    office=office,
                    status=ClearanceStatus.CLEARED,
                    remarks="Cleared by office",
                    updated_by="SYSTEM_TEST",
                )
            )
        db.commit()

    status_body = client.get("/clearance/status/2025-00091", headers=headers).json()
    student_body = client.get("/students/2025-00091/clearance", headers=headers).json()

    assert status_body["is_fully_cleared"] is True
    assert _slip_identity(status_body["clearance_token"]) == _slip_identity(
        student_body["clearance_slip_token"]
    )
    assert client.post(
        "/verify-slip", json={"token": student_body["clearance_slip_token"]}
    ).status_code == 200
