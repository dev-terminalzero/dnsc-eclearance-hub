"""The migration path is the one that actually runs in production.

``Dockerfile`` boots with ``alembic upgrade head``, while the rest of the suite
builds its schema with ``Base.metadata.create_all``. Nothing else in the repo
compares the two, so a model change that never gets a migration (or a migration
that drifts from the models) would only surface in a deployed container. These
tests run the real Alembic CLI against a throwaway database and compare the
result with the ORM metadata.
"""

import os
import subprocess
import sys

import pytest
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.engine import make_url

from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext

import core.models  # noqa: F401 - registers every table on Base.metadata
from core.database import Base

from support import REPO_ROOT, TEST_DATABASE_URL, TEST_DB_IS_SQLITE

MODEL_TABLES = {
    "students",
    "clearance_records",
    "clearance_audit_events",
    "ingestion_rejections",
    "ingested_drops",
    "staff_users",
    "staff_sessions",
    "student_otps",
}


def run_alembic(url: str, *args: str) -> subprocess.CompletedProcess:
    """Run the Alembic CLI exactly as the container does, against ``url``."""
    return subprocess.run(
        [sys.executable, "-m", "alembic", *args],
        cwd=REPO_ROOT,
        env=dict(os.environ, DATABASE_URL=url),
        capture_output=True,
        text=True,
    )


def assert_schema_matches_models(url: str) -> None:
    engine = create_engine(url)
    try:
        with engine.connect() as connection:
            diffs = compare_metadata(
                MigrationContext.configure(connection), Base.metadata
            )
        assert diffs == [], f"migrations diverge from the models: {diffs}"

        tables = set(inspect(engine).get_table_names())
        assert MODEL_TABLES <= tables, f"missing tables: {MODEL_TABLES - tables}"
        assert "alembic_version" in tables
    finally:
        engine.dispose()


def test_migrations_reproduce_the_models_on_a_fresh_database(tmp_path):
    url = f"sqlite:///{tmp_path / 'migrations.db'}"

    upgrade = run_alembic(url, "upgrade", "head")
    assert upgrade.returncode == 0, upgrade.stderr
    assert_schema_matches_models(url)

    # `alembic check` is what a reviewer would run by hand; keep it green too.
    check = run_alembic(url, "check")
    output = check.stdout + check.stderr
    assert check.returncode == 0, output
    assert "No new upgrade operations detected" in output


def test_migrations_round_trip_to_base_and_back(tmp_path):
    """A rollback has to actually work, not just claim to."""
    url = f"sqlite:///{tmp_path / 'roundtrip.db'}"

    assert run_alembic(url, "upgrade", "head").returncode == 0

    downgrade = run_alembic(url, "downgrade", "base")
    assert downgrade.returncode == 0, downgrade.stderr

    engine = create_engine(url)
    try:
        remaining = set(inspect(engine).get_table_names())
    finally:
        engine.dispose()
    assert not (MODEL_TABLES & remaining), f"downgrade left tables behind: {remaining}"

    reupgrade = run_alembic(url, "upgrade", "head")
    assert reupgrade.returncode == 0, reupgrade.stderr
    assert_schema_matches_models(url)


@pytest.mark.skipif(TEST_DB_IS_SQLITE, reason="TEST_DATABASE_URL is SQLite")
def test_migrations_reproduce_the_models_on_postgres():
    """Same check on PostgreSQL, where the DDL is not SQLite's lenient dialect."""
    base_url = make_url(TEST_DATABASE_URL)
    scratch = f"{base_url.database or 'postgres'}_migrations"
    admin_url = base_url.set(database="postgres")

    admin = create_engine(admin_url, isolation_level="AUTOCOMMIT")
    try:
        with admin.connect() as connection:
            try:
                connection.execute(text(f'DROP DATABASE IF EXISTS "{scratch}"'))
                connection.execute(text(f'CREATE DATABASE "{scratch}"'))
            except Exception as exc:  # pragma: no cover - depends on privileges
                pytest.skip(f"cannot create a scratch database: {exc}")
    finally:
        admin.dispose()

    # str(URL) masks the password as "***", which is right for logs and fatal for
    # a subprocess that has to authenticate. Render it explicitly.
    url = base_url.set(database=scratch).render_as_string(hide_password=False)
    assert "***" not in url
    try:
        upgrade = run_alembic(url, "upgrade", "head")
        assert upgrade.returncode == 0, upgrade.stderr
        assert_schema_matches_models(url)

        check = run_alembic(url, "check")
        assert check.returncode == 0, check.stdout + check.stderr
    finally:
        admin = create_engine(admin_url, isolation_level="AUTOCOMMIT")
        try:
            with admin.connect() as connection:
                connection.execute(text(f'DROP DATABASE IF EXISTS "{scratch}"'))
        finally:
            admin.dispose()

def test_alembic_accepts_urls_with_percent_escapes(tmp_path):
    """A URL with a literal percent must not crash Alembic's config layer.

    ``configparser`` reads ``%`` as interpolation, so a percent-encoded password
    or socket path in DATABASE_URL used to abort ``alembic upgrade head`` — the
    first command the container runs. A percent in a SQLite path exercises the
    same code path without needing a server.
    """
    # "%%zz" is not a valid percent-escape, so both SQLAlchemy 2.0 (literal path)
    # and 2.1 (which decodes escapes in the URL path) keep it verbatim - and
    # configparser still chokes on the bare '%', which is the bug being pinned.
    url = f"sqlite:///{tmp_path / 'pct%zzencoded.db'}"

    upgrade = run_alembic(url, "upgrade", "head")
    assert upgrade.returncode == 0, upgrade.stderr
    assert "invalid interpolation syntax" not in upgrade.stderr
    assert (tmp_path / "pct%zzencoded.db").exists()

    check = run_alembic(url, "check")
    assert check.returncode == 0, check.stdout + check.stderr
