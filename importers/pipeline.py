import asyncio
import csv
import io
import json
import logging
import random
from collections import defaultdict
from datetime import datetime, timezone
from decimal import Decimal
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse
import defusedxml.ElementTree as ET
import httpx
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from core.config import settings
from core.models import (
    Student,
    ClearanceRecord,
    ClearanceAuditEvent,
    IngestionRejectionLog,
    IngestedDrop,
    OfficeType,
    ClearanceStatus,
    utc_now,
)
from core.schemas import (
    REGISTRAR_ENROLLED_STATUS,
    REGISTRAR_LOA_STATUS,
    RegistrarStudentItem,
    LibraryBorrowerItem,
    AccountingCSVRow,
)
from security.crypto import (
    verify_drop_file_manifest,
    read_drop_manifest,
    validate_drop_manifest_freshness,
    SecurityError,
)

logger = logging.getLogger("zenith.importer")


def consume_drop_manifest(db: Session, file_path: Path, manifest_path: Path) -> bytes:
    """Verify a signed drop once and record its signature to stop replays.

    A valid signed file could previously be copied back into the drop folder
    indefinitely, re-applying an old snapshot over newer office records. The
    HMAC signature covers the manifest body (file, source, sha256, nonce,
    issued_at), so storing it in ``ingested_drops`` makes every bundle single-use.
    """
    raw_bytes = verify_drop_file_manifest(file_path, manifest_path)
    body = read_drop_manifest(manifest_path)
    validate_drop_manifest_freshness(body)

    signature = body["signature"]
    try:
        db.add(
            IngestedDrop(
                signature=signature,
                file_name=file_path.name[:255],
                source=str(body.get("source", ""))[:30],
                nonce=str(body.get("nonce", ""))[:64] or None,
                ingested_at=utc_now(),
            )
        )
        db.flush()
    except IntegrityError:
        # A failed INSERT leaves the session in a pending-rollback state; clear
        # it so scan_drop_folder can log the rejection and quarantine the file.
        db.rollback()
        raise SecurityError(f"REJECTED {file_path.name}: duplicate or replayed signed drop") from None
    return raw_bytes


def log_rejection(db: Session, source: str, raw_payload: str, reason: str) -> None:
    db.add(
        IngestionRejectionLog(
            source=source,
            raw_payload=raw_payload[:2000],
            reason=reason[:255],
        )
    )


def _validation_reason(exc: Exception) -> str:
    """Describe a validation failure without echoing the offending record.

    ``str(ValidationError)`` embeds the whole input payload, which would copy
    student names, card numbers and fines into the rejection log that admins
    read and that is exported with reports. Only the field path and the
    message are kept; the payload itself already has its own column.
    """
    if isinstance(exc, ValidationError):
        parts: list[str] = []
        for err in exc.errors()[:3]:
            loc = ".".join(str(part) for part in err.get("loc", ()))
            msg = str(err.get("msg", "invalid value"))
            parts.append(f"{loc}: {msg}" if loc else msg)
        return "; ".join(parts) or "invalid record"
    # ValueError/TypeError from our own validators: the message is authored by
    # this codebase (e.g. "Unrecognised registrar enrolment status: 'X'").
    return str(exc)


def _integrity_reason(exc: IntegrityError) -> str:
    """Name the violated constraint instead of leaking the offending values.

    psycopg2/aiosqlite render the failed row into ``str(exc.orig)`` (for
    PostgreSQL: ``DETAIL: Key (student_id)=(2021-0001) already exists``).
    Constraint name plus SQLSTATE is enough to debug and carries no data.
    """
    orig = getattr(exc, "orig", None)
    constraint = getattr(getattr(orig, "diag", None), "constraint_name", None)
    sqlstate = getattr(orig, "pgcode", None) or getattr(orig, "sqlstate", None)
    if constraint:
        return f"Database integrity error: constraint {constraint} violated"
    if sqlstate:
        return f"Database integrity error: SQLSTATE {sqlstate}"
    return "Database integrity error"


def upsert_clearance(
    db: Session,
    student_id: str,
    office: OfficeType,
    status: ClearanceStatus,
    remarks: str | None,
    updated_by: str = "SYSTEM_IMPORT",
    manual: bool = False,
) -> bool:
    """Write one office clearance row; return False if a manual HOLD was kept.

    Authoritative feeds (Registrar API, signed Library XML, signed Accounting
    CSV) must never erase a HOLD placed by a staff member: doing so silently
    revokes a valid clearance slip and can let a flagged student pass. Only a
    staff sign-off (``manual=True``) may clear a manual override.
    """
    stmt = select(ClearanceRecord).where(
        ClearanceRecord.student_id == student_id,
        ClearanceRecord.office == office,
    )
    record = db.scalar(stmt)
    if record and record.manual_override and not manual:
        logger.info(
            "Preserving manual HOLD for %s/%s during %s update",
            student_id,
            office.value,
            updated_by,
        )
        return False

    manual_override = manual and status == ClearanceStatus.HOLD
    old_status = record.status if record else None
    changed = (
        record is None
        or record.status != status
        or record.remarks != remarks
        or record.updated_by != updated_by
        or record.manual_override != manual_override
    )
    if not changed:
        return True

    if record:
        record.status = status
        record.remarks = remarks
        record.updated_by = updated_by
        record.manual_override = manual_override
    else:
        db.add(
            ClearanceRecord(
                student_id=student_id,
                office=office,
                status=status,
                remarks=remarks,
                updated_by=updated_by,
                manual_override=manual_override,
            )
        )
    # Append-only history: every state transition is recorded, including the
    # original creation and changes made by staff or authoritative imports.
    db.add(
        ClearanceAuditEvent(
            student_id=student_id,
            office=office,
            old_status=old_status,
            new_status=status,
            remarks=remarks[:255] if remarks else None,
            updated_by=updated_by[:60],
            changed_at=utc_now(),
        )
    )
    db.flush()
    return True


MAX_REGISTRAR_PAGES = 1000
# A drop file is parsed into memory, so an oversized or hostile drop must be
# refused before it can exhaust the worker. 16 MiB is far above any real
# Library XML or Accounting CSV export.
MAX_DROP_FILE_BYTES = 16 * 1024 * 1024
REGISTRAR_RETRY_COUNT = 3
MAX_RETRY_AFTER_SECONDS = 60
# Transient upstream conditions: throttling plus every flavour of 5xx.
# A 4xx such as 401/404 means our key or path is wrong and retrying only
# hammers the Registrar, so those raise immediately.
REGISTRAR_RETRYABLE_STATUS = frozenset({429, 500, 502, 503, 504})
REGISTRAR_BACKOFF_BASE_SECONDS = 0.5


def _registrar_backoff_delay(attempt: int) -> float:
    """Exponential backoff with jitter, capped like ``Retry-After``."""
    base = REGISTRAR_BACKOFF_BASE_SECONDS * (2 ** attempt)
    return min(base + random.uniform(0.0, base / 2), float(MAX_RETRY_AFTER_SECONDS))


def _registrar_list_url() -> str:
    """Normalize the configured base URL.

    ``REGISTRAR_API_URL`` must point at the collection endpoint because the
    client appends ``?page=...&size=...``. If a bare origin is configured
    (e.g. ``http://127.0.0.1:8001``), append the official Starter Kit path
    instead of silently requesting ``http://127.0.0.1:8001?page=1&size=20``.
    """
    url = settings.REGISTRAR_API_URL.strip()
    if urlparse(url).path in ("", "/"):
        url = url.rstrip("/") + "/api/v1/students"
    return url


def _parse_retry_after(value: str | None, default: int = 2) -> int:
    """Parse Retry-After as either delta-seconds or an HTTP-date, clamped."""
    if not value:
        return default
    try:
        return max(1, min(int(value), MAX_RETRY_AFTER_SECONDS))
    except (TypeError, ValueError):
        pass
    try:
        target = parsedate_to_datetime(value)
        if target.tzinfo is None:
            target = target.replace(tzinfo=timezone.utc)
        delta = (target - datetime.now(timezone.utc)).total_seconds()
        return max(1, min(int(delta), MAX_RETRY_AFTER_SECONDS))
    except (TypeError, ValueError):
        return default


async def fetch_all_registrar_students() -> list[dict[str, Any]]:
    all_students: list[dict[str, Any]] = []
    page = 1
    size = 20
    base_url = _registrar_list_url()

    async with httpx.AsyncClient(timeout=10.0) as client:
        while True:
            url = f"{base_url}?page={page}&size={size}"
            data_page: dict[str, Any] | None = None

            last_error = "no response"

            for attempt in range(REGISTRAR_RETRY_COUNT):
                is_last_attempt = attempt == REGISTRAR_RETRY_COUNT - 1
                try:
                    resp = await client.get(
                        url, headers={"X-API-Key": settings.REGISTRAR_API_KEY}
                    )
                except httpx.TransportError as exc:
                    # Timeouts, DNS failures, connection resets: all transient.
                    last_error = f"{type(exc).__name__}: {exc}"
                    if is_last_attempt:
                        break
                    delay = _registrar_backoff_delay(attempt)
                    logger.warning(
                        "Registrar transport error on page %d (%s); retrying in %.1fs",
                        page,
                        last_error,
                        delay,
                    )
                    await asyncio.sleep(delay)
                    continue

                if resp.status_code in REGISTRAR_RETRYABLE_STATUS:
                    last_error = f"HTTP {resp.status_code}"
                    if is_last_attempt:
                        break
                    retry_after = resp.headers.get("Retry-After")
                    delay = (
                        float(_parse_retry_after(retry_after))
                        if retry_after
                        else _registrar_backoff_delay(attempt)
                    )
                    logger.warning(
                        "Registrar returned %d on page %d; retrying in %.1fs (R5)",
                        resp.status_code,
                        page,
                        delay,
                    )
                    await asyncio.sleep(delay)
                    continue

                # Non-retryable (bad key, wrong path, malformed request).
                resp.raise_for_status()
                data_page = resp.json()
                break

            if data_page is None:
                # Never silently return a partial/empty sync: an unavailable
                # upstream must surface as an error to the caller.
                raise RuntimeError(
                    f"Registrar API unavailable after {REGISTRAR_RETRY_COUNT} "
                    f"attempts (page {page}): {last_error}."
                )

            if "data" not in data_page:
                break
            if not isinstance(data_page["data"], list):
                raise RuntimeError(
                    f"Registrar API returned a non-list 'data' field on page {page}."
                )

            all_students.extend(data_page["data"])
            if not data_page.get("has_next", False):
                break

            page += 1
            if page > MAX_REGISTRAR_PAGES:
                raise RuntimeError(
                    f"Registrar pagination exceeded {MAX_REGISTRAR_PAGES} pages; "
                    "aborting to avoid an infinite loop."
                )

    return all_students


def _apply_registrar_record(db: Session, item: dict[str, Any]) -> None:
    """Validate and write one Registrar record.

    Raises ``ValueError``/``ValidationError`` for data-quality traps and lets
    database errors propagate, so the caller can isolate this record.
    """
    validated = RegistrarStudentItem.model_validate(item)

    stmt = select(Student).where(Student.student_id == validated.student_id)
    student = db.scalar(stmt)
    # ``status`` is already upper-cased and whitelisted by the schema.
    status = validated.status
    is_enrolled = status == REGISTRAR_ENROLLED_STATUS

    if not student:
        student = Student(
            student_id=validated.student_id,
            full_name=validated.full_name,
            program_code=validated.program_code,
            program_name=validated.program_name,
            year_level=validated.year_level,
            email=validated.email,
            academic_status=status,
            is_enrolled=is_enrolled,
        )
        db.add(student)
        db.flush()
        for off in (OfficeType.LIBRARY, OfficeType.ACCOUNTING, OfficeType.OSA):
            upsert_clearance(db, student.student_id, off, ClearanceStatus.PENDING, "Pending office action")
    else:
        student.full_name = validated.full_name
        student.program_code = validated.program_code
        student.program_name = validated.program_name
        student.year_level = validated.year_level
        student.email = validated.email
        student.academic_status = status
        student.is_enrolled = is_enrolled

    if status == REGISTRAR_LOA_STATUS:
        upsert_clearance(
            db,
            student.student_id,
            OfficeType.REGISTRAR,
            ClearanceStatus.HOLD,
            "Student on Leave of Absence (LOA) - Academic clearance withheld",
        )
    elif status == REGISTRAR_ENROLLED_STATUS:
        upsert_clearance(
            db,
            student.student_id,
            OfficeType.REGISTRAR,
            ClearanceStatus.CLEARED,
            "Cleared by Registrar",
        )
    else:
        # Known but non-enrolled (dropped, graduated, transferred, ...).
        # Withhold the Registrar requirement and say exactly why, instead of
        # clearing a student the Registrar no longer reports as enrolled.
        upsert_clearance(
            db,
            student.student_id,
            OfficeType.REGISTRAR,
            ClearanceStatus.HOLD,
            f"Registrar status {status}: student not currently enrolled - "
            "academic clearance withheld",
        )


def process_registrar_records(db: Session, raw_records: list[dict[str, Any]]) -> dict[str, int]:
    """Ingest a Registrar batch, isolating each record in its own SAVEPOINT.

    One trap, duplicate key or constraint violation must not discard the rest
    of the batch: the failing record is rolled back to its savepoint, logged in
    the rejection table, and the remaining records are still committed.
    """
    stats = {"processed": 0, "rejected": 0}

    for item in raw_records:
        try:
            with db.begin_nested():
                _apply_registrar_record(db, item)
        except (ValidationError, ValueError) as exc:
            # No exc_info: pydantic's ValidationError.__str__ embeds the raw
            # student record, which would leak PII into the server logs.
            logger.warning("Registrar record rejected: %s", _validation_reason(exc))
            log_rejection(
                db,
                "REGISTRAR_API",
                json.dumps(item, default=str),
                f"Validation failed: {_validation_reason(exc)}",
            )
            stats["rejected"] += 1
            continue
        except IntegrityError as exc:
            logger.warning("Registrar record hit a constraint: %s", _integrity_reason(exc))
            log_rejection(
                db,
                "REGISTRAR_API",
                json.dumps(item, default=str),
                _integrity_reason(exc),
            )
            stats["rejected"] += 1
            continue

        stats["processed"] += 1

    db.commit()
    return stats


def ingest_library_xml(db: Session, xml_path: Path, manifest_path: Path) -> dict[str, int]:
    raw_bytes = consume_drop_manifest(db, xml_path, manifest_path)
    stats = {"processed": 0, "rejected": 0}

    try:
        # utf-8-sig accepts the UTF-8 BOM emitted by Excel/PowerShell exports;
        # plain utf-8 leaves \ufeff before the root element and breaks parsing.
        text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        log_rejection(db, "LIBRARY_XML", xml_path.name, "Non-UTF-8 payload; file was not processed")
        db.commit()
        raise SecurityError(f"Non-UTF-8 encoding in {xml_path.name}") from exc

    try:
        root = ET.fromstring(text)
    except Exception as exc:
        # The parser exception and traceback quote fragments of the offending
        # XML; log only the filename and store a bare reason for admins.
        logger.warning("Malformed XML in %s", xml_path.name)
        log_rejection(db, "LIBRARY_XML", xml_path.name, "Malformed XML syntax")
        db.commit()
        raise SecurityError(f"Malformed XML in {xml_path.name}") from exc

    card_aggregates = defaultdict(lambda: {"books": 0, "fines": Decimal("0.00"), "cards": []})
    # Rejected cards must never clear a student: a malformed fine or negative
    # book count can hide an unpaid obligation that a clean card cannot offset.
    rejected_cards_by_student: dict[str, list[str]] = defaultdict(list)

    borrowers = root.findall("./borrower")
    if not borrowers:
        logger.warning(
            "Library XML %s contained no <borrower> records; nothing to import.",
            xml_path.name,
        )

    for elem in borrowers:
        raw_dict = {
            "card": elem.attrib.get("card", "UNKNOWN"),
            "name": elem.findtext("name", default="").strip(),
            "student_no": elem.findtext("studentNo", default="").strip(),
            "program": elem.findtext("program", default="").strip(),
            "year_level": elem.findtext("yearLevel", default="1").strip(),
            "email": elem.findtext("email", default="").strip(),
            "last_borrowed": elem.findtext("lastBorrowed", default="").strip(),
            "unreturned_books": elem.findtext("unreturnedBooks", default="0").strip(),
            "unpaid_fines": elem.findtext("unpaidFines", default="0.00").strip(),
        }

        try:
            validated = LibraryBorrowerItem.model_validate(raw_dict)
        except (ValidationError, ValueError) as exc:
            err_msg = _validation_reason(exc)
            log_rejection(
                db,
                "LIBRARY_XML",
                json.dumps(raw_dict, default=str),
                f"Trap caught ({raw_dict['card']}): {err_msg}",
            )
            stats["rejected"] += 1
            raw_id = raw_dict["student_no"].strip()
            if raw_id and db.scalar(select(Student.student_id).where(Student.student_id == raw_id)):
                rejected_cards_by_student[raw_id].append(raw_dict["card"])
            continue

        stmt = select(Student.student_id).where(Student.student_id == validated.student_no)
        if not db.scalar(stmt):
            log_rejection(
                db,
                "LIBRARY_XML",
                json.dumps(raw_dict, default=str),
                f"Golden Record Violation: student {validated.student_no} not in Registrar",
            )
            stats["rejected"] += 1
            continue

        card_aggregates[validated.student_no]["books"] += validated.unreturned_books
        card_aggregates[validated.student_no]["fines"] += validated.unpaid_fines
        card_aggregates[validated.student_no]["cards"].append(validated.card)

    for student_id in sorted(set(card_aggregates) | set(rejected_cards_by_student)):
        agg = card_aggregates.get(
            student_id, {"books": 0, "fines": Decimal("0.00"), "cards": []}
        )
        rejected = rejected_cards_by_student.get(student_id, [])
        is_clear = (
            agg["books"] == 0
            and agg["fines"] == Decimal("0.00")
            and not rejected
        )
        status = ClearanceStatus.CLEARED if is_clear else ClearanceStatus.HOLD
        remarks = f"Books: {agg['books']}, Fines: PHP {agg['fines']:.2f} (Cards: {', '.join(agg['cards']) or 'none'})"
        if rejected:
            remarks += f"; unresolved card(s): {', '.join(rejected)}"
        upsert_clearance(db, student_id, OfficeType.LIBRARY, status, remarks[:255])
        stats["processed"] += 1

    db.commit()
    return stats


def ingest_accounting_csv(db: Session, csv_path: Path, manifest_path: Path) -> dict[str, int]:
    raw_bytes = consume_drop_manifest(db, csv_path, manifest_path)
    stats = {"processed": 0, "rejected": 0}

    try:
        # utf-8-sig strips a leading BOM so the first CSV header is "StudentNo",
        # not "\ufeffStudentNo" (which would reject every row).
        text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        log_rejection(db, "ACCOUNTING_CSV", csv_path.name, "Non-UTF-8 payload; file was not processed")
        db.commit()
        raise SecurityError(f"Non-UTF-8 encoding in {csv_path.name}") from exc

    # Aggregate all valid rows per student before writing one clearance record:
    # writing per row lets a later zero-balance term silently erase an earlier
    # unpaid balance (last-row-wins), clearing a student who still owes money.
    balances: dict[str, Decimal] = defaultdict(lambda: Decimal("0.00"))
    terms_by_student: dict[str, list[str]] = defaultdict(list)
    rejected_rows_by_student: dict[str, int] = defaultdict(int)

    reader = csv.DictReader(io.StringIO(text))
    for row in reader:
        raw_id = str(row.get("StudentNo", row.get("student_no", "")) or "").strip()
        try:
            validated = AccountingCSVRow.model_validate(row)
        except (ValidationError, ValueError) as exc:
            err_msg = _validation_reason(exc)
            log_rejection(db, "ACCOUNTING_CSV", json.dumps(row, default=str), f"Trap caught: {err_msg}")
            stats["rejected"] += 1
            if raw_id and db.scalar(select(Student.student_id).where(Student.student_id == raw_id)):
                rejected_rows_by_student[raw_id] += 1
            continue

        stmt = select(Student.student_id).where(Student.student_id == validated.student_no)
        if not db.scalar(stmt):
            log_rejection(
                db,
                "ACCOUNTING_CSV",
                json.dumps(row, default=str),
                f"Golden Record Violation: student {validated.student_no} not in Registrar",
            )
            stats["rejected"] += 1
            continue

        expected_balance = validated.assessed - validated.paid
        if expected_balance != validated.balance:
            logger.warning(
                "Accounting row %s: Assessed(%s) - Paid(%s) = %s, but Balance is %s",
                validated.student_no,
                validated.assessed,
                validated.paid,
                expected_balance,
                validated.balance,
            )

        balances[validated.student_no] += validated.balance
        terms_by_student[validated.student_no].append(validated.term)
        stats["processed"] += 1

    for student_id in sorted(set(balances) | set(rejected_rows_by_student)):
        total = balances.get(student_id, Decimal("0.00"))
        rejected = rejected_rows_by_student.get(student_id, 0)
        is_clear = total <= Decimal("0.00") and rejected == 0
        status = ClearanceStatus.CLEARED if is_clear else ClearanceStatus.HOLD
        terms = ", ".join(dict.fromkeys(terms_by_student.get(student_id, [])))[:120]
        remarks = f"Balance: PHP {total:.2f} (Terms: {terms or 'none'})"
        if rejected:
            remarks += f"; {rejected} rejected row(s) require manual review"
        upsert_clearance(db, student_id, OfficeType.ACCOUNTING, status, remarks[:255])

    db.commit()
    return stats


def scan_drop_folder(db: Session) -> dict[str, dict[str, int]]:
    drop_dir = Path(settings.DROP_FOLDER_PATH)
    drop_dir.mkdir(parents=True, exist_ok=True)
    processed_dir = drop_dir / "processed"
    quarantine_dir = drop_dir / "quarantine"
    processed_dir.mkdir(exist_ok=True)
    quarantine_dir.mkdir(exist_ok=True)

    results: dict[str, dict[str, int]] = {}

    for file_path in sorted(drop_dir.iterdir()):
        if file_path.is_dir() or file_path.name.endswith(".manifest.json"):
            continue

        try:
            drop_size = file_path.stat().st_size
        except OSError as exc:
            logger.warning("Cannot stat drop file %s: %s", file_path.name, exc)
            continue

        if drop_size > MAX_DROP_FILE_BYTES:
            log_rejection(
                db,
                "DROP_FOLDER_SEC",
                file_path.name,
                f"Drop file is {drop_size} bytes, above the "
                f"{MAX_DROP_FILE_BYTES} byte limit; it was not processed",
            )
            db.commit()
            dest_file = quarantine_dir / file_path.name
            if dest_file.exists():
                dest_file.unlink()
            file_path.replace(dest_file)
            results[file_path.name] = {"processed": 0, "rejected": 1}
            continue

        manifest_path = drop_dir / f"{file_path.name}.manifest.json"
        if not manifest_path.exists():
            # An unsigned drop is a policy violation, not something to ignore
            # silently. Record it so administrators can see the attempt.
            log_rejection(
                db,
                "DROP_FOLDER_SEC",
                file_path.name,
                "Missing HMAC manifest; file was not processed",
            )
            db.commit()
            # Quarantine the unsigned file so subsequent cycles do not re-log
            # the same violation and grow the rejection table indefinitely.
            dest_file = quarantine_dir / file_path.name
            if dest_file.exists():
                dest_file.unlink()
            file_path.replace(dest_file)
            continue

        try:
            if file_path.suffix.lower() == ".xml":
                results[file_path.name] = ingest_library_xml(db, file_path, manifest_path)
            elif file_path.suffix.lower() == ".csv":
                results[file_path.name] = ingest_accounting_csv(db, file_path, manifest_path)
            else:
                continue

            dest_file = processed_dir / file_path.name
            dest_manifest = processed_dir / manifest_path.name
            if dest_file.exists():
                dest_file.unlink()
            if dest_manifest.exists():
                dest_manifest.unlink()
            file_path.replace(dest_file)
            manifest_path.replace(dest_manifest)
        except SecurityError as exc:
            log_rejection(db, "DROP_FOLDER_SEC", file_path.name, str(exc))
            db.commit()
            dest_file = quarantine_dir / file_path.name
            dest_manifest = quarantine_dir / manifest_path.name
            if dest_file.exists():
                dest_file.unlink()
            if dest_manifest.exists():
                dest_manifest.unlink()
            file_path.replace(dest_file)
            if manifest_path.exists():
                manifest_path.replace(dest_manifest)
            results[file_path.name] = {"processed": 0, "rejected": 1}

    return results