"""Regression tests for drop hygiene, log redaction and holiday fallback (M6-M10)."""

import asyncio
import dataclasses
from datetime import date, datetime, timedelta, timezone
import logging
from pathlib import Path
import time

import httpx
import pytest
from sqlalchemy import select

import api.main as main_module
from core.config import settings
from core.models import IngestionRejectionLog
from importers.pipeline import ingest_library_xml, process_registrar_records, scan_drop_folder
import importers.pipeline as pipeline_module
from security.crypto import SecurityError
import services.holidays as holidays_module
from services.holidays import (
    _easter_sunday,
    _fallback_holidays,
    calculate_clearance_deadline,
    get_ph_holidays,
)
from support import TestingSessionLocal, _registrar_row, _signed_file, client

STUDENT_ID = "2025-00001"


def test_unsigned_drop_is_quarantined_once(tmp_path: Path, monkeypatch):
    """M6: an unsigned drop must not re-log the same rejection every cycle."""
    monkeypatch.setattr(
        pipeline_module,
        "settings",
        dataclasses.replace(settings, DROP_FOLDER_PATH=str(tmp_path)),
    )
    (tmp_path / "orphan.csv").write_text("StudentNo,Name\n", encoding="utf-8")

    with TestingSessionLocal() as db:
        assert scan_drop_folder(db) == {}
        reasons = [r.reason for r in db.scalars(select(IngestionRejectionLog)).all()]
        assert sum("Missing HMAC manifest" in r for r in reasons) == 1

        assert scan_drop_folder(db) == {}
        reasons = [r.reason for r in db.scalars(select(IngestionRejectionLog)).all()]
        assert sum("Missing HMAC manifest" in r for r in reasons) == 1

    assert (tmp_path / "quarantine" / "orphan.csv").exists()
    assert not (tmp_path / "orphan.csv").exists()


def test_malformed_xml_does_not_leak_payload_into_server_logs(tmp_path: Path, caplog):
    """M7: exc_info on a ParseError prints the raw XML fragment."""
    marker = "marker-pii-5520"
    payload, manifest = _signed_file(
        tmp_path,
        "broken.xml",
        f"<libraryExport><borrower card='LIB-1'>{marker}</borrower".encode(),
        "library",
    )

    with caplog.at_level(logging.WARNING, logger="zenith.importer"):
        with pytest.raises(SecurityError):
            ingest_library_xml(TestingSessionLocal(), payload, manifest)

    assert marker not in caplog.text
    assert "Malformed XML in broken.xml" in caplog.text


def test_registrar_validation_does_not_leak_payload_into_server_logs(caplog):
    """M7: ValidationError.__str__ embeds the whole rejected student record."""
    marker = "marker-pii-9911"
    row = _registrar_row("2025-00001", "SANTOS", status=marker)

    with caplog.at_level(logging.WARNING, logger="zenith.importer"):
        with TestingSessionLocal() as db:
            stats = process_registrar_records(db, [row])
            reasons = [r.reason for r in db.scalars(select(IngestionRejectionLog)).all()]

    assert stats == {"processed": 0, "rejected": 1}
    assert marker not in caplog.text
    assert all(marker not in reason for reason in reasons)


def test_fallback_holidays_are_briefly_cached_but_retried(monkeypatch):
    """M9: avoid a live-API timeout on every inquiry, but still retry later."""
    monkeypatch.setattr(holidays_module, "_HOLIDAY_CACHE", {})
    monkeypatch.setattr(holidays_module, "_FALLBACK_CACHE", {})
    calls = {"count": 0}

    class _BoomClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def get(self, url):
            calls["count"] += 1
            raise httpx.ConnectError("offline")

    monkeypatch.setattr(holidays_module.httpx, "AsyncClient", _BoomClient)

    for _ in range(3):
        assert asyncio.run(get_ph_holidays(2099)) == _fallback_holidays(2099)
    assert calls["count"] == 1
    assert 2099 not in holidays_module._HOLIDAY_CACHE

    # Once the short TTL has passed, the live API is tried again.
    holidays_module._FALLBACK_CACHE[2099] = (time.monotonic() - 120, set())
    asyncio.run(get_ph_holidays(2099))
    assert calls["count"] == 2


def test_fallback_holidays_include_computable_holy_week():
    """M10: Maundy Thursday, Good Friday and Black Saturday are PH holidays."""
    assert _easter_sunday(2026) == date(2026, 4, 5)
    for day in (date(2026, 4, 2), date(2026, 4, 3), date(2026, 4, 4)):
        assert day in _fallback_holidays(2026)
    # Good Friday 2027 (Easter = 2027-03-28) is also derived, not hardcoded.
    assert _easter_sunday(2027) - timedelta(days=2) in _fallback_holidays(2027)


def test_offline_deadline_skips_holy_week(monkeypatch):
    monkeypatch.setattr(holidays_module, "_HOLIDAY_CACHE", {})
    monkeypatch.setattr(holidays_module, "_FALLBACK_CACHE", {})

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
    # Thu 2026-04-02 through Sun 2026-04-05 are Holy Week/Easter; next business day is Mon 04-06.
    assert asyncio.run(calculate_clearance_deadline(date(2026, 4, 1), business_days=1)) == date(2026, 4, 6)


def test_scheduler_logs_summary_instead_of_printing(monkeypatch, capsys, caplog):
    """M8: the hold summary goes to the logger; create_all is gone."""
    import scheduler as scheduler_module
    from support import TestingSessionLocal

    async def _boom():
        raise RuntimeError("offline")

    monkeypatch.setattr(scheduler_module, "fetch_all_registrar_students", _boom)
    monkeypatch.setattr(scheduler_module, "SessionLocal", TestingSessionLocal)
    monkeypatch.setattr(scheduler_module, "scan_drop_folder", lambda db: {})

    with caplog.at_level(logging.INFO, logger="zenith.scheduler"):
        stats = asyncio.run(scheduler_module.run_scheduled_cycle())

    assert capsys.readouterr().out == ""
    assert "Active Holds" in caplog.text
    assert set(stats["hold_summary"])  # offices enumerated without printing


def test_status_endpoint_offloads_blocking_db_queries(monkeypatch):
    """M9: the async status endpoint must not run ORM queries on the event loop."""
    original = main_module._load_status_inquiry_snapshot

    def _assert_off_loop(*args, **kwargs):
        with pytest.raises(RuntimeError):
            asyncio.get_running_loop()  # no loop in a worker thread
        return original(*args, **kwargs)

    monkeypatch.setattr(main_module, "_load_status_inquiry_snapshot", _assert_off_loop)
    resp = client.get(
        f"/clearance/status/{STUDENT_ID}", headers={"X-Identity-Factor": "DELA CRUZ"}
    )
    assert resp.status_code == 200
