"""Tests for the staff-account CLI in scripts/manage_staff.py.

This tool is the documented remediation path for rotating published demo
passwords, so its create/reset/delete behaviour (including session
revocation on reset) is pinned here against the test database.
"""

import argparse
from datetime import datetime, timedelta, timezone
import os
import subprocess
import sys

import pytest
from sqlalchemy import create_engine, select

import scripts.manage_staff as manage_staff
from core.database import Base
from core.models import OfficeType, StaffSession, StaffUser
from security.crypto import verify_password
from security.sessions import hash_session_token
from support import REPO_ROOT, TestingSessionLocal


@pytest.fixture(autouse=True)
def _use_test_database(monkeypatch):
    monkeypatch.setattr(manage_staff, "SessionLocal", TestingSessionLocal)


def _get(username: str) -> StaffUser | None:
    with TestingSessionLocal() as db:
        return db.scalar(select(StaffUser).where(StaffUser.username == username))


def test_create_staff_account_stores_verified_credentials(capsys):
    args = argparse.Namespace(
        username="new_officer", office="LIBRARY", password="NewPass!2026", admin=False
    )
    assert manage_staff.cmd_create(args) == 0
    assert "Created staff account 'new_officer' (LIBRARY)" in capsys.readouterr().out

    user = _get("new_officer")
    assert user is not None
    assert user.office == OfficeType.LIBRARY
    assert user.is_admin is False
    assert verify_password("NewPass!2026", user.password_hash)
    assert not verify_password("wrong-password", user.password_hash)


def test_create_admin_account_sets_admin_flag():
    args = argparse.Namespace(
        username="new_admin", office="OSA", password="AdminPass!2026", admin=True
    )
    assert manage_staff.cmd_create(args) == 0
    user = _get("new_admin")
    assert user is not None
    assert user.is_admin is True
    assert user.office == OfficeType.OSA


def test_create_duplicate_username_is_refused(capsys):
    args = argparse.Namespace(
        username="osa_officer", office="OSA", password="Whatever!2026", admin=False
    )
    assert manage_staff.cmd_create(args) == 1
    assert "already exists" in capsys.readouterr().err
    # The seeded account is untouched.
    assert verify_password("OsaPass!2025", _get("osa_officer").password_hash)


def test_reset_password_rotates_credentials_and_revokes_sessions(capsys):
    with TestingSessionLocal() as db:
        for token in ("reset-token-1", "reset-token-2"):
            db.add(
                StaffSession(
                    token=hash_session_token(token),
                    username="osa_officer",
                    expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
                )
            )
        db.commit()

    args = argparse.Namespace(username="osa_officer", password="Rotated!2026")
    assert manage_staff.cmd_reset_password(args) == 0
    assert "revoked 2 active session(s)" in capsys.readouterr().out

    user = _get("osa_officer")
    assert verify_password("Rotated!2026", user.password_hash)
    assert not verify_password("OsaPass!2025", user.password_hash)
    with TestingSessionLocal() as db:
        remaining = db.scalars(select(StaffSession)).all()
    assert remaining == []


def test_reset_password_missing_user_returns_error(capsys):
    args = argparse.Namespace(username="ghost_user", password="Whatever!2026")
    assert manage_staff.cmd_reset_password(args) == 1
    assert "not found" in capsys.readouterr().err


def test_delete_removes_account_and_missing_user_returns_error(capsys):
    assert manage_staff.cmd_delete(argparse.Namespace(username="library_staff")) == 0
    assert "Deleted staff account 'library_staff'" in capsys.readouterr().out
    assert _get("library_staff") is None

    assert manage_staff.cmd_delete(argparse.Namespace(username="library_staff")) == 1
    assert "not found" in capsys.readouterr().err


def test_list_shows_seeded_accounts_with_roles(capsys):
    assert manage_staff.cmd_list(argparse.Namespace()) == 0
    out = capsys.readouterr().out
    assert "osa_officer" in out
    assert "LIBRARY" in out
    assert "registrar_admin" in out
    assert "ADMIN" in out


def test_list_with_no_accounts_says_so(capsys):
    with TestingSessionLocal() as db:
        for user in db.scalars(select(StaffUser)).all():
            db.delete(user)
        db.commit()
    assert manage_staff.cmd_list(argparse.Namespace()) == 0
    assert "No staff accounts found." in capsys.readouterr().out


def test_cli_end_to_end_against_a_file_database(tmp_path):
    """Exercise the real argparse entry point in a subprocess."""
    db_path = tmp_path / "cli.db"
    engine = create_engine(f"sqlite:///{db_path}")
    Base.metadata.create_all(bind=engine)
    engine.dispose()

    env = dict(os.environ, DATABASE_URL=f"sqlite:///{db_path}")

    def run(*argv: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, "scripts/manage_staff.py", *argv],
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )

    created = run("create", "cli_user", "ACCOUNTING", "CliPass!2026", "--admin")
    assert created.returncode == 0, created.stderr
    assert "Created staff account 'cli_user' (ACCOUNTING)" in created.stdout

    listed = run("list")
    assert listed.returncode == 0, listed.stderr
    assert "cli_user" in listed.stdout
    assert "ADMIN" in listed.stdout

    duplicate = run("create", "cli_user", "ACCOUNTING", "CliPass!2026")
    assert duplicate.returncode == 1
    assert "already exists" in duplicate.stderr

    reset = run("reset-password", "cli_user", "NewCliPass!2026")
    assert reset.returncode == 0, reset.stderr

    deleted = run("delete", "cli_user")
    assert deleted.returncode == 0, deleted.stderr
    assert run("list").stdout.strip() == "No staff accounts found."

    invalid = run("create", "bad_office_user", "WRONG_OFFICE", "CliPass!2026")
    assert invalid.returncode == 2
