"""Tests for ``scheduler.main()`` and the cycle's error branches.

``run_scheduled_cycle`` had one indirect test through the operations suite;
``main()`` itself — argument validation, the fail-fast migration step, the
``--once`` path, and the daemon loop's signal handling — had none, which left
``scheduler.py`` the least-covered module. These tests drive ``main()`` with
its seams (migrations, the cycle, ``signal.signal``, ``time``) monkeypatched,
so no real alarm, sleep, or migration runs.
"""
import asyncio
import json
import logging
import signal

import pytest

import scheduler as scheduler_module
from core.models import ClearanceRecord, ClearanceStatus, OfficeType, Student
from support import TestingSessionLocal


class _FakeClock:
    """Deterministic ``time.monotonic``/``time.sleep`` pair.

    ``sleep`` advances the clock instead of waiting, so the daemon's
    sliced-sleep loop runs instantly and the test can assert it honoured
    the interval deadline.
    """

    def __init__(self):
        self.now = 0.0

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


def _install_fake_clock(monkeypatch):
    clock = _FakeClock()
    monkeypatch.setattr(scheduler_module.time, "monotonic", clock.monotonic)
    monkeypatch.setattr(scheduler_module.time, "sleep", clock.sleep)
    return clock


def _capture_signal_handlers(monkeypatch):
    # Record only the first handler per signal: asyncio.run() installs its
    # own SIGINT handler (one that raises KeyboardInterrupt) through the same
    # patched ``signal.signal`` while a cycle runs, and that must not replace
    # the scheduler's ``_request_stop`` or the test would interrupt itself.
    handlers = {}

    def _record(signum, handler):
        previous = handlers.get(signum, signal.SIG_DFL)
        handlers.setdefault(signum, handler)
        return previous

    monkeypatch.setattr(scheduler_module.signal, "signal", _record)
    return handlers


@pytest.mark.parametrize("interval", ["0", "-3"])
def test_main_rejects_non_positive_interval_before_migrating(monkeypatch, interval):
    migrations = []
    monkeypatch.setattr(scheduler_module, "_run_migrations", lambda: migrations.append(1))
    monkeypatch.setattr(
        "sys.argv", ["scheduler.py", "--once", f"--interval={interval}"]
    )

    with pytest.raises(SystemExit) as excinfo:
        scheduler_module.main()

    assert excinfo.value.code == 2
    assert migrations == []


def test_main_exits_1_when_migration_fails(monkeypatch, caplog):
    cycles = []

    def _boom():
        raise RuntimeError("alembic exploded")

    async def _fake_cycle(poll_registrar=True):
        cycles.append(poll_registrar)
        return {}

    monkeypatch.setattr(scheduler_module, "_run_migrations", _boom)
    monkeypatch.setattr(scheduler_module, "run_scheduled_cycle", _fake_cycle)
    monkeypatch.setattr("sys.argv", ["scheduler.py", "--once"])

    with caplog.at_level(logging.ERROR, logger="zenith.scheduler"):
        with pytest.raises(SystemExit) as excinfo:
            scheduler_module.main()

    assert excinfo.value.code == 1
    assert cycles == []
    assert "Schema migration failed (RuntimeError)" in caplog.text


def test_run_migrations_upgrades_to_head(monkeypatch):
    recorded = {}

    class _Config:
        def __init__(self, path):
            recorded["path"] = path

    def _upgrade(config, revision):
        recorded["config"] = config
        recorded["revision"] = revision

    monkeypatch.setattr("alembic.config.Config", _Config)
    monkeypatch.setattr("alembic.command.upgrade", _upgrade)

    scheduler_module._run_migrations()

    assert recorded["path"] == "alembic.ini"
    assert isinstance(recorded["config"], _Config)
    assert recorded["revision"] == "head"


@pytest.mark.parametrize(
    "extra_args,expected_poll",
    [([], True), (["--no-registrar"], False)],
)
def test_once_runs_a_single_cycle(monkeypatch, extra_args, expected_poll):
    migrations = []
    polls = []

    async def _fake_cycle(poll_registrar=True):
        polls.append(poll_registrar)
        return {"registrar": {}, "drop_folder": {}, "hold_summary": {}}

    monkeypatch.setattr(scheduler_module, "_run_migrations", lambda: migrations.append(1))
    monkeypatch.setattr(scheduler_module, "run_scheduled_cycle", _fake_cycle)
    monkeypatch.setattr("sys.argv", ["scheduler.py", "--once", *extra_args])

    scheduler_module.main()

    assert migrations == [1]
    assert polls == [expected_poll]


def test_daemon_registers_both_signals_and_stops_on_signal(monkeypatch, caplog):
    handlers = _capture_signal_handlers(monkeypatch)
    polls = []

    async def _fake_cycle(poll_registrar=True):
        polls.append(poll_registrar)
        # Simulate SIGTERM arriving mid-cycle: finish this cycle, then exit.
        handlers[signal.SIGTERM](signal.SIGTERM, None)
        return {"registrar": {}, "drop_folder": {}, "hold_summary": {}}

    monkeypatch.setattr(scheduler_module, "_run_migrations", lambda: None)
    monkeypatch.setattr(scheduler_module, "run_scheduled_cycle", _fake_cycle)
    monkeypatch.setattr(
        "sys.argv", ["scheduler.py", "--interval", "5", "--no-registrar"]
    )

    with caplog.at_level(logging.INFO, logger="zenith.scheduler"):
        scheduler_module.main()

    assert polls == [False]
    assert set(handlers) == {signal.SIGINT, signal.SIGTERM}
    assert "Scheduler stopped cleanly." in caplog.text


def test_daemon_survives_a_failed_cycle(monkeypatch, caplog):
    handlers = _capture_signal_handlers(monkeypatch)
    clock = _install_fake_clock(monkeypatch)
    calls = []

    async def _flaky_cycle(poll_registrar=True):
        calls.append(poll_registrar)
        if len(calls) == 1:
            raise RuntimeError("cycle boom")
        handlers[signal.SIGINT](signal.SIGINT, None)
        return {"registrar": {}, "drop_folder": {}, "hold_summary": {}}

    monkeypatch.setattr(scheduler_module, "_run_migrations", lambda: None)
    monkeypatch.setattr(scheduler_module, "run_scheduled_cycle", _flaky_cycle)
    monkeypatch.setattr("sys.argv", ["scheduler.py", "--interval", "5"])

    with caplog.at_level(logging.INFO, logger="zenith.scheduler"):
        scheduler_module.main()

    # One bad cycle must not kill the daemon: it looped, slept out the
    # interval (in fake time), ran a second cycle, then stopped on signal.
    assert len(calls) == 2
    assert clock.now >= 5.0
    assert "Scheduled cycle failed" in caplog.text


def test_cycle_skips_registrar_when_not_polling(monkeypatch):
    async def _boom():
        raise AssertionError("Registrar must not be fetched when polling is off")

    monkeypatch.setattr(scheduler_module, "fetch_all_registrar_students", _boom)
    monkeypatch.setattr(scheduler_module, "SessionLocal", TestingSessionLocal)
    monkeypatch.setattr(scheduler_module, "scan_drop_folder", lambda db: {})

    stats = asyncio.run(scheduler_module.run_scheduled_cycle(poll_registrar=False))

    assert stats["registrar"] == {"skipped": 1}
    assert stats["drop_folder"] == {}
    assert stats["hold_summary"] == {office.value: 0 for office in OfficeType}


def test_cycle_counts_and_logs_active_holds(monkeypatch, caplog):
    with TestingSessionLocal() as db:
        db.add(
            Student(
                student_id="2025-00002",
                full_name="SANTOS, Maria R.",
                program_code="BSIT",
                program_name="Bachelor of Science in Information Technology",
                year_level=2,
                email="maria@dnsc.edu.ph",
                academic_status="ENROLLED",
                is_enrolled=True,
            )
        )
        db.add(
            ClearanceRecord(
                student_id="2025-00002",
                office=OfficeType.LIBRARY,
                status=ClearanceStatus.HOLD,
                remarks="Unreturned book",
                updated_by="library_staff",
            )
        )
        db.commit()

    monkeypatch.setattr(scheduler_module, "SessionLocal", TestingSessionLocal)
    monkeypatch.setattr(scheduler_module, "scan_drop_folder", lambda db: {})

    with caplog.at_level(logging.INFO, logger="zenith.scheduler"):
        stats = asyncio.run(scheduler_module.run_scheduled_cycle(poll_registrar=False))

    expected = {office.value: 0 for office in OfficeType}
    expected[OfficeType.LIBRARY.value] = 1
    assert stats["hold_summary"] == expected
    assert "[LIBRARY] Active Holds: 1" in caplog.text
    assert "Unreturned book" in caplog.text


def test_cycle_reports_drop_folder_failure_without_leaking_details(monkeypatch):
    async def _no_students():
        return []

    def _boom(db):
        raise RuntimeError("http://files.internal/drop?key=SUPER-SECRET")

    monkeypatch.setattr(scheduler_module, "fetch_all_registrar_students", _no_students)
    monkeypatch.setattr(
        scheduler_module, "process_registrar_records", lambda db, raw: {"processed": 0}
    )
    monkeypatch.setattr(scheduler_module, "SessionLocal", TestingSessionLocal)
    monkeypatch.setattr(scheduler_module, "scan_drop_folder", _boom)

    stats = asyncio.run(scheduler_module.run_scheduled_cycle())

    assert stats["drop_folder"] == {"error": "Drop-folder scan failed; see logs."}
    assert "SUPER-SECRET" not in json.dumps(stats)
    assert "files.internal" not in json.dumps(stats)
