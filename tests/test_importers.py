import asyncio
import dataclasses
import hashlib
import hmac
import json
from pathlib import Path
import httpx
import pytest
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from core.config import settings
from core.models import (
    Student,
    ClearanceRecord,
    IngestionRejectionLog,
    OfficeType,
    ClearanceStatus,
)
from core.schemas import LibraryBorrowerItem, AccountingCSVRow
from security.crypto import (
    verify_drop_file_manifest,
    SecurityError,
)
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

from support import (
    TestingSessionLocal,
    _Always503Client,
    _EndlessNextClient,
    _FakeResponse,
    _PaginatedClient,
    _registrar_row,
    _scripted_client_factory,
    _signed_file,
    client,
)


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
        "/students/2025-00002/clearance", headers={"X-Identity-Factor": "LOPEZ"}
    )
    assert resp.status_code == 200
    reg_office = [o for o in resp.json()["offices"] if o["office"] == "REGISTRAR"][0]
    assert reg_office["status"] == "HOLD"
    assert "LOA" in reg_office["remarks"]

def test_non_enrolled_registrar_status_places_a_hold_not_a_clearance():
    with TestingSessionLocal() as db:
        stats = process_registrar_records(
            db,
            [
                {
                    "student_id": "2025-00081",
                    "last_name": "REYES",
                    "first_name": "Mia",
                    "program": "IT",
                    "year_level": 1,
                    "status": "DROPPED",
                }
            ],
        )
        assert stats == {"processed": 1, "rejected": 0}

        record = db.scalar(
            select(ClearanceRecord).where(
                ClearanceRecord.student_id == "2025-00081",
                ClearanceRecord.office == OfficeType.REGISTRAR,
            )
        )
        assert record is not None
        assert record.status == ClearanceStatus.HOLD
        assert "not currently enrolled" in (record.remarks or "").lower()
        assert "DROPPED" in (record.remarks or "")

        student = db.scalar(select(Student).where(Student.student_id == "2025-00081"))
        assert student.is_enrolled is False
        assert student.academic_status == "DROPPED"

def test_unknown_registrar_status_is_quarantined_instead_of_cleared():
    with TestingSessionLocal() as db:
        stats = process_registrar_records(
            db,
            [
                {
                    "student_id": "2025-00082",
                    "last_name": "VILLA",
                    "first_name": "Noel",
                    "program": "IT",
                    "year_level": 1,
                    # Typo of ENROLLED: must never be interpreted as "cleared".
                    "status": "ENROLED",
                }
            ],
        )
        assert stats == {"processed": 0, "rejected": 1}
        assert (
            db.scalar(
                select(ClearanceRecord).where(
                    ClearanceRecord.student_id == "2025-00082"
                )
            )
            is None
        )
        rejection = db.scalar(
            select(IngestionRejectionLog).where(
                IngestionRejectionLog.source == "REGISTRAR_API"
            )
        )
        assert rejection is not None
        assert "Unrecognised registrar enrolment status" in rejection.reason
        assert "ENROLED" in rejection.reason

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
        "/students/2025-00001/clearance", headers={"X-Identity-Factor": "DELA CRUZ"}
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

def _demo_settings(monkeypatch, drop_dir: Path):
    """Point the demo generator, the verifier and the pipeline at one key/dir."""
    from scripts import seed_demo

    demo = dataclasses.replace(
        settings, DROP_FOLDER_PATH=str(drop_dir), STARTER_HMAC_KEY="test-drop-key"
    )
    monkeypatch.setattr(seed_demo, "settings", demo)
    monkeypatch.setattr(crypto_module, "settings", demo)
    monkeypatch.setattr(pipeline_module, "settings", demo)
    return seed_demo


def test_signed_drop_bundle_verifies(tmp_path: Path, monkeypatch):
    seed_demo = _demo_settings(monkeypatch, tmp_path)

    seed_demo.write_signed_drop_file(
        tmp_path, "accounting_batch.csv", "StudentNo,Name\n2025-00001,Juan\n", "accounting"
    )
    payload = tmp_path / "accounting_batch.csv"
    manifest = tmp_path / "accounting_batch.csv.manifest.json"

    assert verify_drop_file_manifest(payload, manifest) == payload.read_bytes()

    # A corrupted signature must be rejected, not accepted with a warning.
    seed_demo.write_signed_drop_file(
        tmp_path, "forged.csv", "StudentNo,Name\n2025-00001,Juan\n", "accounting",
        tamper_hmac=True,
    )
    with pytest.raises(SecurityError, match="signature invalid"):
        verify_drop_file_manifest(
            tmp_path / "forged.csv", tmp_path / "forged.csv.manifest.json"
        )


def test_signed_drop_bundle_ingests_end_to_end(tmp_path: Path, monkeypatch):
    """The bundles the demo launcher writes must ingest cleanly."""
    seed_demo = _demo_settings(monkeypatch, tmp_path)
    seed_demo.generate_drop_folder_bundles()

    with TestingSessionLocal() as db:
        process_registrar_records(db, seed_demo.demo_masterlist())
        stats = scan_drop_folder(db)

    library = stats["library_batch_01.xml"]
    assert library["processed"] > 0
    assert (tmp_path / "processed" / "library_batch_01.xml").exists()

    # The deliberately tampered bundle is quarantined by the HMAC check.
    assert stats["library_tampered_02.xml"] == {"processed": 0, "rejected": 1}
    assert (tmp_path / "quarantine" / "library_tampered_02.xml").exists()

    assert stats["accounting_batch_01.csv"]["processed"] > 0
    assert (tmp_path / "processed" / "accounting_batch_01.csv").exists()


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

def test_registrar_client_raises_after_retries_exhausted(monkeypatch):
    async def _no_sleep(_seconds):
        return None

    monkeypatch.setattr(pipeline_module.asyncio, "sleep", _no_sleep)
    monkeypatch.setattr(pipeline_module.httpx, "AsyncClient", _Always503Client)
    with pytest.raises(RuntimeError, match="unavailable after"):
        asyncio.run(fetch_all_registrar_students())

def test_registrar_client_follows_pagination(monkeypatch):
    monkeypatch.setattr(pipeline_module.httpx, "AsyncClient", _PaginatedClient)
    data = asyncio.run(fetch_all_registrar_students())
    assert [d["student_id"] for d in data] == ["2025-00001", "2025-00002"]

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

def test_registrar_client_retries_429_and_5xx(monkeypatch):
    sleeps = []

    async def _record_sleep(seconds):
        sleeps.append(seconds)

    script = [
        _FakeResponse(429, {"error": "slow down"}, {"Retry-After": "2"}),
        _FakeResponse(503, {"error": "busy"}, {"Retry-After": "1"}),
    ]
    monkeypatch.setattr(pipeline_module.asyncio, "sleep", _record_sleep)
    monkeypatch.setattr(
        pipeline_module.httpx, "AsyncClient", _scripted_client_factory(script)
    )

    data = asyncio.run(fetch_all_registrar_students())

    assert [row["student_id"] for row in data] == ["2025-00009"]
    # Retry-After is honoured for both retryable statuses.
    assert sleeps == [2.0, 1.0]

def test_registrar_client_retries_transport_errors_with_backoff(monkeypatch):
    sleeps = []

    async def _record_sleep(seconds):
        sleeps.append(seconds)

    script = [httpx.ConnectTimeout("timed out")]
    monkeypatch.setattr(pipeline_module.asyncio, "sleep", _record_sleep)
    monkeypatch.setattr(
        pipeline_module.httpx, "AsyncClient", _scripted_client_factory(script)
    )

    data = asyncio.run(fetch_all_registrar_students())

    assert [row["student_id"] for row in data] == ["2025-00009"]
    assert len(sleeps) == 1
    assert 0 < sleeps[0] <= pipeline_module.MAX_RETRY_AFTER_SECONDS

def test_registrar_client_does_not_retry_authorization_failures(monkeypatch):
    calls = {"count": 0}

    class _UnauthorizedClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def get(self, url, headers=None):
            calls["count"] += 1
            return _FakeResponse(401, {"error": "bad key"})

    async def _no_sleep(_seconds):
        return None

    monkeypatch.setattr(pipeline_module.asyncio, "sleep", _no_sleep)
    monkeypatch.setattr(pipeline_module.httpx, "AsyncClient", _UnauthorizedClient)

    with pytest.raises(httpx.HTTPStatusError):
        asyncio.run(fetch_all_registrar_students())

    # A bad key or wrong path is not transient: fail fast, once.
    assert calls["count"] == 1

def test_registrar_client_reports_last_error_after_exhausting_retries(monkeypatch):
    async def _no_sleep(_seconds):
        return None

    script = [
        _FakeResponse(500),
        _FakeResponse(502),
        _FakeResponse(504),
    ]
    monkeypatch.setattr(pipeline_module.asyncio, "sleep", _no_sleep)
    monkeypatch.setattr(
        pipeline_module.httpx, "AsyncClient", _scripted_client_factory(script)
    )

    with pytest.raises(RuntimeError, match="HTTP 504"):
        asyncio.run(fetch_all_registrar_students())

def test_batch_savepoint_isolates_a_database_failure(monkeypatch):
    original_upsert = pipeline_module.upsert_clearance

    def _upsert_or_boom(db, student_id, office, status, remarks, updated_by="SYSTEM_IMPORT"):
        if student_id == "2025-00052":
            raise IntegrityError(
                "INSERT INTO clearance_records", {}, Exception("UNIQUE constraint failed")
            )
        return original_upsert(db, student_id, office, status, remarks, updated_by)

    monkeypatch.setattr(pipeline_module, "upsert_clearance", _upsert_or_boom)

    batch = [
        _registrar_row("2025-00051", "ALVAREZ"),
        _registrar_row("2025-00052", "BAUTISTA"),
        _registrar_row("2025-00053", "CASTRO"),
    ]

    with TestingSessionLocal() as db:
        stats = process_registrar_records(db, batch)
        persisted = {student.student_id for student in db.scalars(select(Student)).all()}
        reasons = [log.reason for log in db.scalars(select(IngestionRejectionLog)).all()]

    assert stats == {"processed": 2, "rejected": 1}
    assert {"2025-00051", "2025-00053"} <= persisted
    # The failing record's partial writes were rolled back to its savepoint.
    assert "2025-00052" not in persisted
    assert any("integrity" in reason.lower() for reason in reasons)

def test_batch_keeps_good_records_around_a_validation_trap():
    batch = [
        _registrar_row("2025-00061", "DELOS REYES"),
        _registrar_row("2025-00062", "ESPIRITU", status="ENROLED"),  # typo trap
        _registrar_row("2025-00063", "FLORES"),
    ]

    with TestingSessionLocal() as db:
        stats = process_registrar_records(db, batch)
        persisted = {student.student_id for student in db.scalars(select(Student)).all()}

    assert stats == {"processed": 2, "rejected": 1}
    assert {"2025-00061", "2025-00063"} <= persisted
    assert "2025-00062" not in persisted

def test_oversized_drop_file_is_quarantined(tmp_path: Path, monkeypatch):
    payload, manifest = _signed_file(
        tmp_path, "huge.csv", b"StudentNo,Name\n2025-0001,OVER\n", "accounting"
    )
    monkeypatch.setattr(
        pipeline_module,
        "settings",
        dataclasses.replace(settings, DROP_FOLDER_PATH=str(tmp_path)),
    )
    monkeypatch.setattr(pipeline_module, "MAX_DROP_FILE_BYTES", 8)

    with TestingSessionLocal() as db:
        stats = scan_drop_folder(db)
        rejection = db.scalar(
            select(IngestionRejectionLog).where(
                IngestionRejectionLog.source == "DROP_FOLDER_SEC"
            )
        )

    assert stats["huge.csv"] == {"processed": 0, "rejected": 1}
    assert rejection is not None and "above the 8 byte limit" in rejection.reason
    assert (tmp_path / "quarantine" / "huge.csv").exists()
    assert not payload.exists()
    assert not (tmp_path / "quarantine" / manifest.name).exists()  # manifest stays put


def test_registrar_rejection_reason_does_not_echo_the_record():
    """A rejection must not copy the record into the admin-visible reason.

    pydantic's own ``str(ValidationError)`` embeds the whole input, so a missing
    field would drag every other field of that row into the quarantine log.
    """
    marker = "marker-pii-7731@example.edu"
    with TestingSessionLocal() as db:
        stats = process_registrar_records(
            db,
            [
                {
                    "student_id": "2025-00083",
                    "first_name": "Ana",
                    # last_name omitted on purpose: the error is about this
                    # field, and the payload must not ride along with it.
                    "program": "IT",
                    "year_level": 2,
                    "email": marker,
                    "status": "ENROLLED",
                }
            ],
        )

        assert stats == {"processed": 0, "rejected": 1}
        rejection = db.scalar(
            select(IngestionRejectionLog).where(
                IngestionRejectionLog.source == "REGISTRAR_API"
            )
        )

    assert rejection is not None
    assert "last_name" in rejection.reason
    assert marker not in rejection.reason
    # The record itself is still kept so an admin can actually fix it.
    assert marker in rejection.raw_payload


def test_registrar_integrity_rejection_names_the_constraint_not_the_value(monkeypatch):
    class _Diag:
        constraint_name = "uq_students_email"

    class _Orig(Exception):
        diag = _Diag()
        pgcode = "23505"

        def __str__(self):
            return (
                'duplicate key value violates unique constraint "uq_students_email"\n'
                "DETAIL:  Key (email)=(marker-pii-9911@example.edu) already exists."
            )

    def _boom(db, item):
        raise IntegrityError("INSERT INTO students ...", {}, _Orig())

    monkeypatch.setattr(pipeline_module, "_apply_registrar_record", _boom)

    with TestingSessionLocal() as db:
        stats = process_registrar_records(db, [_registrar_row("2025-00084", "DELA CRUZ")])
        rejection = db.scalar(
            select(IngestionRejectionLog).where(
                IngestionRejectionLog.source == "REGISTRAR_API"
            )
        )

    assert stats == {"processed": 0, "rejected": 1}
    assert rejection is not None
    assert "uq_students_email" in rejection.reason
    assert "marker-pii-9911" not in rejection.reason
    assert "DETAIL" not in rejection.reason


def test_malformed_xml_rejection_stores_a_bare_reason(tmp_path: Path):
    marker = "marker-pii-5520"
    payload, manifest = _signed_file(
        tmp_path,
        "broken.xml",
        f"<libraryExport><borrower card='LIB-1'>{marker}</borrower".encode(),
        "library",
    )

    with TestingSessionLocal() as db:
        with pytest.raises(SecurityError):
            ingest_library_xml(db, payload, manifest)
        rejection = db.scalar(
            select(IngestionRejectionLog).where(
                IngestionRejectionLog.source == "LIBRARY_XML"
            )
        )

    assert rejection is not None
    assert rejection.reason == "Malformed XML syntax"
    assert marker not in rejection.reason
