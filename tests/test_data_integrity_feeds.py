"""Regression tests for authoritative-feed data integrity (C2, C3, C4)."""

import dataclasses
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
from pathlib import Path

import pytest
from sqlalchemy import select

from core.config import settings
from core.models import (
    ClearanceRecord,
    IngestedDrop,
    IngestionRejectionLog,
    OfficeType,
    ClearanceStatus,
)
from importers.pipeline import scan_drop_folder
import importers.pipeline as pipeline_module
from support import TestingSessionLocal, _signed_file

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
BAD_LIBRARY_CARD_XML = (
    b'<root><borrower card="LIB-0001">'
    b"<name>DELA CRUZ, Juan M.</name>"
    b"<studentNo>2025-00001</studentNo>"
    b"<program>BSIT</program>"
    b"<yearLevel>3</yearLevel>"
    b"<email>juan@dnsc.edu.ph</email>"
    b"<lastBorrowed>01/01/2026</lastBorrowed>"
    b"<unreturnedBooks>0</unreturnedBooks>"
    b"<unpaidFines>0.00</unpaidFines>"
    b"</borrower>"
    b'<borrower card="LIB-0099">'
    b"<name>DELA CRUZ, Juan M.</name>"
    b"<studentNo>2025-00001</studentNo>"
    b"<program>BSIT</program>"
    b"<yearLevel>3</yearLevel>"
    b"<email>juan@dnsc.edu.ph</email>"
    b"<lastBorrowed>01/01/2026</lastBorrowed>"
    b"<unreturnedBooks>-3</unreturnedBooks>"
    b"<unpaidFines>0.00</unpaidFines>"
    b"</borrower></root>"
)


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


def _point_drop_folder(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(
        pipeline_module,
        "settings",
        dataclasses.replace(settings, DROP_FOLDER_PATH=str(tmp_path)),
    )


def test_later_zero_balance_row_does_not_erase_earlier_debt(tmp_path: Path, monkeypatch):
    _point_drop_folder(monkeypatch, tmp_path)
    """C2: aggregate all accounting rows before writing one clearance."""
    csv_content = (
        b"StudentNo,Name,Term,Assessed,Paid,Balance\n"
        b'2025-00001,"DELA CRUZ, Juan M.",1S 2026-2027,9200.00,4200.00,5000.00\n'
        b'2025-00001,"DELA CRUZ, Juan M.",2S 2026-2027,9200.00,9200.00,0.00\n'
    )
    payload, manifest = _signed_file(tmp_path, "acc.csv", csv_content, "accounting")

    with TestingSessionLocal() as db:
        stats = scan_drop_folder(db)

    assert stats["acc.csv"] == {"processed": 2, "rejected": 0}
    record = _record(OfficeType.ACCOUNTING)
    assert record.status == ClearanceStatus.HOLD
    assert "5000.00" in (record.remarks or "")


def test_rejected_accounting_row_keeps_student_on_hold(tmp_path: Path, monkeypatch):
    _point_drop_folder(monkeypatch, tmp_path)
    csv_content = (
        b"StudentNo,Name,Term,Assessed,Paid,Balance\n"
        b'2025-00001,"DELA CRUZ, Juan M.",1S 2026-2027,9200.00,9200.00,0.00\n'
        b'2025-00001,"DELA CRUZ, Juan M.",2S 2026-2027,9200.00,abc,x\n'
    )
    payload, manifest = _signed_file(tmp_path, "acc.csv", csv_content, "accounting")

    with TestingSessionLocal() as db:
        stats = scan_drop_folder(db)

    assert stats["acc.csv"] == {"processed": 1, "rejected": 1}
    assert _record(OfficeType.ACCOUNTING).status == ClearanceStatus.HOLD


def test_rejected_library_card_does_not_clear_student(tmp_path: Path, monkeypatch):
    _point_drop_folder(monkeypatch, tmp_path)
    """C3: a clean card plus a malformed card must not yield CLEARED."""
    _signed_file(tmp_path, "library.xml", BAD_LIBRARY_CARD_XML, "library")

    with TestingSessionLocal() as db:
        stats = scan_drop_folder(db)

    assert stats["library.xml"] == {"processed": 1, "rejected": 1}
    record = _record(OfficeType.LIBRARY)
    assert record.status == ClearanceStatus.HOLD
    assert "LIB-0099" in (record.remarks or "")


def test_clean_library_import_still_clears(tmp_path: Path, monkeypatch):
    _point_drop_folder(monkeypatch, tmp_path)
    _signed_file(tmp_path, "library.xml", CLEAN_LIBRARY_XML, "library")

    with TestingSessionLocal() as db:
        stats = scan_drop_folder(db)

    assert stats["library.xml"] == {"processed": 1, "rejected": 0}
    assert _record(OfficeType.LIBRARY).status == ClearanceStatus.CLEARED


def test_signed_drop_cannot_be_replayed(tmp_path: Path, monkeypatch):
    """C4: copying an already-ingested signed bundle back must be quarantined."""
    _point_drop_folder(monkeypatch, tmp_path)
    _point_drop_folder(monkeypatch, tmp_path)
    csv_content = (
        b"StudentNo,Name,Term,Assessed,Paid,Balance\n"
        b'2025-00001,"DELA CRUZ, Juan M.",1S 2026-2027,9200.00,9200.00,0.00\n'
    )
    payload, manifest = _signed_file(tmp_path, "acc.csv", csv_content, "accounting")

    with TestingSessionLocal() as db:
        assert scan_drop_folder(db)["acc.csv"] == {"processed": 1, "rejected": 0}
    assert (tmp_path / "processed" / "acc.csv").exists()

    # A legitimate later change puts the student back on HOLD.
    with TestingSessionLocal() as db:
        record = db.scalar(
            select(ClearanceRecord).where(
                ClearanceRecord.student_id == STUDENT_ID,
                ClearanceRecord.office == OfficeType.ACCOUNTING,
            )
        )
        record.status = ClearanceStatus.HOLD
        record.remarks = "Later manual review"
        db.commit()

    # Replay the exact signed payload + manifest from processed/.
    (tmp_path / "acc.csv").write_bytes((tmp_path / "processed" / "acc.csv").read_bytes())
    (tmp_path / manifest.name).write_bytes(
        (tmp_path / "processed" / manifest.name).read_bytes()
    )
    with TestingSessionLocal() as db:
        stats = scan_drop_folder(db)
        reasons = [log.reason for log in db.scalars(select(IngestionRejectionLog)).all()]
        ledger_count = len(db.scalars(select(IngestedDrop)).all())

    assert stats["acc.csv"] == {"processed": 0, "rejected": 1}
    assert any("replayed" in reason for reason in reasons)
    assert ledger_count == 1
    assert (tmp_path / "quarantine" / "acc.csv").exists()
    assert _record(OfficeType.ACCOUNTING).status == ClearanceStatus.HOLD


@pytest.mark.parametrize("offset_seconds", [-90000, 90000])
def test_expired_or_future_signed_manifest_is_rejected(tmp_path: Path, monkeypatch, offset_seconds):
    _point_drop_folder(monkeypatch, tmp_path)
    csv_content = (
        b"StudentNo,Name,Term,Assessed,Paid,Balance\n"
        b'2025-00001,"DELA CRUZ, Juan M.",1S 2026-2027,9200.00,9200.00,0.00\n'
    )
    payload = tmp_path / "stale.csv"
    payload.write_bytes(csv_content)
    body = {
        "file": "stale.csv",
        "source": "accounting",
        "sha256": hashlib.sha256(csv_content).hexdigest(),
        "nonce": "fixed-nonce",
        "issued_at": (datetime.now(timezone.utc) + timedelta(seconds=offset_seconds)).isoformat(),
    }
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    body["signature"] = hmac.new(
        settings.STARTER_HMAC_KEY.encode("utf-8"), canonical, hashlib.sha256
    ).hexdigest()
    (tmp_path / "stale.csv.manifest.json").write_text(json.dumps(body), encoding="utf-8")

    with TestingSessionLocal() as db:
        stats = scan_drop_folder(db)
        ledger_count = len(db.scalars(select(IngestedDrop)).all())

    assert stats["stale.csv"] == {"processed": 0, "rejected": 1}
    assert ledger_count == 0
    assert (tmp_path / "quarantine" / "stale.csv").exists()
