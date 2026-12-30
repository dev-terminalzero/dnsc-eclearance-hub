"""Regressions for manual staff holds, sign-off input bounds, and drop decoding.

Authoritative imports (Registrar API, signed Library XML, signed Accounting
CSV) must not silently erase a HOLD placed by a staff member: that both drops
the hold and revokes a valid clearance slip via the state fingerprint.
"""

import dataclasses
from pathlib import Path

import pytest
from sqlalchemy import select

from core.config import settings
from core.models import (
    ClearanceRecord,
    IngestionRejectionLog,
    OfficeType,
    ClearanceStatus,
)
from importers.pipeline import (
    ingest_accounting_csv,
    ingest_library_xml,
    process_registrar_records,
    scan_drop_folder,
)
import importers.pipeline as pipeline_module
from support import (
    TestingSessionLocal,
    _registrar_row,
    _signed_file,
    client,
)

STUDENT_ID = "2025-00001"
CLEAN_LIBRARY_XML = (
    b'<root><borrower card="LIB-0001">'
    b"<name>DELA CRUZ, Juan M.</name>"
    b"<studentNo>2025-00001</studentNo>"
    b"<program>BSIT</program>"
    b"<yearLevel>3</yearLevel>"
    b"<email>juan@dnsc.edu.ph</email>"
    b"<lastBorrowed>01/01/2026</lastBorrowed>"
    b"<unreturnedBooks>0</unreturnedBooks>"
    b"<unpaidFines>0.00</unpaidFines>"
    b"</borrower></root>"
)
CLEAN_ACCOUNTING_CSV = (
    b"StudentNo,Name,Term,Assessed,Paid,Balance\n"
    b'2025-00001,"DELA CRUZ, Juan M.",1S 2026-2027,9200.00,9200.00,0.00\n'
)


def _staff_sign_off(office: str, status: str, username: str, password: str, remarks: str = "Manual staff decision"):
    response = client.post(
        f"/offices/{office}/sign-off",
        json={"student_id": STUDENT_ID, "status": status, "remarks": remarks},
        auth=(username, password),
    )
    assert response.status_code == 200, response.text


def _record(office: OfficeType) -> ClearanceRecord:
    with TestingSessionLocal() as db:
        record = db.scalar(
            select(ClearanceRecord).where(
                ClearanceRecord.student_id == STUDENT_ID,
                ClearanceRecord.office == office,
            )
        )
        assert record is not None
        return record


def test_registrar_sync_preserves_manual_registrar_hold():
    _staff_sign_off("REGISTRAR", "HOLD", "registrar_admin", "RegAdmin!2025", "Manual academic hold")

    with TestingSessionLocal() as db:
        stats = process_registrar_records(db, [_registrar_row(STUDENT_ID, "DELA CRUZ")])

    assert stats == {"processed": 1, "rejected": 0}
    record = _record(OfficeType.REGISTRAR)
    assert record.status == ClearanceStatus.HOLD
    assert record.remarks == "Manual academic hold"
    assert record.updated_by == "registrar_admin"
    assert record.manual_override is True


def test_library_signed_import_preserves_manual_library_hold(tmp_path: Path):
    _staff_sign_off("LIBRARY", "HOLD", "library_staff", "LibPass!2025", "Unreturned Physics manual")
    payload, manifest = _signed_file(tmp_path, "library.xml", CLEAN_LIBRARY_XML, "library")

    with TestingSessionLocal() as db:
        stats = ingest_library_xml(db, payload, manifest)

    assert stats == {"processed": 1, "rejected": 0}
    record = _record(OfficeType.LIBRARY)
    assert record.status == ClearanceStatus.HOLD
    assert record.remarks == "Unreturned Physics manual"
    assert record.updated_by == "library_staff"
    assert record.manual_override is True


def test_accounting_signed_import_preserves_manual_accounting_hold(tmp_path: Path):
    _staff_sign_off("ACCOUNTING", "HOLD", "registrar_admin", "RegAdmin!2025", "Payment plan hold")
    payload, manifest = _signed_file(tmp_path, "accounting.csv", CLEAN_ACCOUNTING_CSV, "accounting")

    with TestingSessionLocal() as db:
        stats = ingest_accounting_csv(db, payload, manifest)

    assert stats == {"processed": 1, "rejected": 0}
    record = _record(OfficeType.ACCOUNTING)
    assert record.status == ClearanceStatus.HOLD
    assert record.remarks == "Payment plan hold"
    assert record.updated_by == "registrar_admin"
    assert record.manual_override is True


def test_staff_clear_releases_manual_override(tmp_path: Path):
    _staff_sign_off("LIBRARY", "HOLD", "library_staff", "LibPass!2025")
    assert _record(OfficeType.LIBRARY).manual_override is True

    _staff_sign_off("LIBRARY", "CLEARED", "library_staff", "LibPass!2025")
    payload, manifest = _signed_file(tmp_path, "library.xml", CLEAN_LIBRARY_XML, "library")
    with TestingSessionLocal() as db:
        ingest_library_xml(db, payload, manifest)

    record = _record(OfficeType.LIBRARY)
    assert record.status == ClearanceStatus.CLEARED
    assert record.updated_by == "SYSTEM_IMPORT"
    assert record.manual_override is False


def test_import_does_not_resurrect_slip_after_manual_hold():
    _staff_sign_off("OSA", "CLEARED", "osa_officer", "OsaPass!2025")
    inquiry = client.get(
        f"/students/{STUDENT_ID}/clearance", headers={"X-Identity-Factor": "DELA CRUZ"}
    )
    token = inquiry.json()["clearance_slip_token"]
    assert client.post("/verify-slip", json={"token": token}).status_code == 200

    _staff_sign_off("REGISTRAR", "HOLD", "registrar_admin", "RegAdmin!2025", "Manual revocation")
    with TestingSessionLocal() as db:
        process_registrar_records(db, [_registrar_row(STUDENT_ID, "DELA CRUZ")])

    # The manual hold must survive the ENROLLED sync, so the slip stays revoked.
    assert client.post("/verify-slip", json={"token": token}).status_code == 409


def test_sign_off_remarks_match_the_255_char_column():
    too_long = "X" * 5000
    response = client.post(
        "/offices/LIBRARY/sign-off",
        json={"student_id": STUDENT_ID, "status": "HOLD", "remarks": too_long},
        auth=("registrar_admin", "RegAdmin!2025"),
    )
    assert response.status_code == 422

    assert client.post(
        "/offices/LIBRARY/sign-off",
        json={"student_id": STUDENT_ID, "status": "HOLD", "remarks": "X" * 256},
        auth=("registrar_admin", "RegAdmin!2025"),
    ).status_code == 422

    boundary = "Y" * 255
    assert client.post(
        "/offices/LIBRARY/sign-off",
        json={"student_id": STUDENT_ID, "status": "HOLD", "remarks": boundary},
        auth=("registrar_admin", "RegAdmin!2025"),
    ).status_code == 200
    assert _record(OfficeType.LIBRARY).remarks == boundary


def test_utf8_bom_signed_drops_are_accepted(tmp_path: Path):
    """Excel/PowerShell exports start with a UTF-8 BOM; it must not reject rows."""
    csv_payload, csv_manifest = _signed_file(
        tmp_path, "bom.csv", b"\xef\xbb\xbf" + CLEAN_ACCOUNTING_CSV, "accounting"
    )
    xml_payload, xml_manifest = _signed_file(
        tmp_path, "bom.xml", b"\xef\xbb\xbf" + CLEAN_LIBRARY_XML, "library"
    )

    with TestingSessionLocal() as db:
        assert ingest_accounting_csv(db, csv_payload, csv_manifest) == {
            "processed": 1,
            "rejected": 0,
        }
        assert ingest_library_xml(db, xml_payload, xml_manifest) == {
            "processed": 1,
            "rejected": 0,
        }
        assert not list(db.scalars(select(IngestionRejectionLog)))

    assert _record(OfficeType.ACCOUNTING).status == ClearanceStatus.CLEARED
    assert _record(OfficeType.LIBRARY).status == ClearanceStatus.CLEARED


@pytest.mark.parametrize("filename", ["bad.csv", "bad.xml"])
def test_non_utf8_signed_drop_is_quarantined_instead_of_500(tmp_path: Path, monkeypatch, filename):
    _signed_file(tmp_path, filename, b"\xff\xfeStudentNo,Name\n", "accounting")
    monkeypatch.setattr(
        pipeline_module,
        "settings",
        dataclasses.replace(settings, DROP_FOLDER_PATH=str(tmp_path)),
    )

    with TestingSessionLocal() as db:
        stats = scan_drop_folder(db)
        reasons = [log.reason for log in db.scalars(select(IngestionRejectionLog)).all()]

    assert stats == {filename: {"processed": 0, "rejected": 1}}
    assert any("Non-UTF-8" in reason for reason in reasons)
    assert (tmp_path / "quarantine" / filename).exists()
    assert not (tmp_path / filename).exists()
