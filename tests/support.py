import dataclasses
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
import re
import uuid
from pathlib import Path
import httpx
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import core.database as database_module
from core.database import get_db
from core.config import settings
from core.models import (
    Student,
    StaffUser,
)
from security.crypto import (
    decode_clearance_slip_token,
)
import security.crypto as crypto_module
import api.main as main_module
from api.main import app


# Shared test infrastructure: one in-memory SQLite engine, one app wiring,
# and the helpers every test module reuses. The per-test fixtures live in
# conftest.py, which imports the engine from here.


# The suite runs on in-memory SQLite by default. Point TEST_DATABASE_URL at a
# PostgreSQL instance (e.g. postgresql+psycopg2://user:pass@localhost/dnsc_test)
# to run the same tests against the production database engine.
TEST_DATABASE_URL = os.environ.get("TEST_DATABASE_URL", "sqlite:///:memory:")
TEST_DB_IS_SQLITE = TEST_DATABASE_URL.startswith("sqlite")

if TEST_DB_IS_SQLITE:
    TEST_ENGINE = create_engine(
        TEST_DATABASE_URL,
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    # Mirror the production engine's PRAGMAs so tests enforce the same FKs.
    event.listen(TEST_ENGINE, "connect", database_module.set_sqlite_pragma)
else:
    TEST_ENGINE = create_engine(TEST_DATABASE_URL, pool_pre_ping=True)

TestingSessionLocal = sessionmaker(autocommit=False, autoflush=True, bind=TEST_ENGINE)

def override_get_db():
    db = TestingSessionLocal()
    try:
        yield db
    finally:
        db.close()

app.dependency_overrides[get_db] = override_get_db

client = TestClient(app)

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
        "nonce": uuid.uuid4().hex,
        "issued_at": datetime.now(timezone.utc).isoformat(),
    }
    canonical = json.dumps(manifest_body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    manifest_body["signature"] = hmac.new(
        settings.STARTER_HMAC_KEY.encode("utf-8"), canonical, hashlib.sha256
    ).hexdigest()
    manifest_path = directory / f"{filename}.manifest.json"
    manifest_path.write_text(json.dumps(manifest_body), encoding="utf-8")
    return payload, manifest_path

def _use_test_hmac_key(monkeypatch) -> None:
    """Pin the drop-folder HMAC key so tests ignore local .env overrides."""
    monkeypatch.setattr(
        crypto_module,
        "settings",
        dataclasses.replace(
            settings, STARTER_HMAC_KEY="test-drop-key"
        ),
    )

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

_STAFF_SEED_ENV_VARS = [
    f"STAFF_PASSWORD_{username.upper()}"
    for username, _office, _password, _is_admin in main_module._STAFF_SEED_ROLES
]

def _clear_staff_password_env(monkeypatch) -> None:
    """Keep seeding tests independent of any local .env / shell overrides."""
    for env_name in _STAFF_SEED_ENV_VARS:
        monkeypatch.delenv(env_name, raising=False)

def _wipe_staff_users() -> None:
    with TestingSessionLocal() as db:
        for user in db.scalars(select(StaffUser)).all():
            db.delete(user)
        db.commit()

def _run_startup_seed(monkeypatch, demo_mode: bool) -> None:
    monkeypatch.setattr(
        main_module, "settings", dataclasses.replace(settings, DEMO_MODE=demo_mode)
    )
    monkeypatch.setattr(main_module, "engine", TEST_ENGINE)
    monkeypatch.setattr(main_module, "SessionLocal", TestingSessionLocal)
    main_module._seed_initial_staff()

def _staff_users_by_name() -> dict[str, StaffUser]:
    with TestingSessionLocal() as db:
        return {user.username: user for user in db.scalars(select(StaffUser)).all()}

def _scripted_client_factory(script: list):
    """Build a fake AsyncClient that replays ``script`` then returns one page."""

    class _ScriptedClient:
        def __init__(self, *args, **kwargs):
            self.calls = 0

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def get(self, url, headers=None):
            self.calls += 1
            if script:
                step = script.pop(0)
                if isinstance(step, Exception):
                    raise step
                return step
            return _FakeResponse(
                200, {"data": [{"student_id": "2025-00009"}], "has_next": False}
            )

    return _ScriptedClient

def _registrar_row(student_id, last_name, first_name="Test", status="ENROLLED"):
    return {
        "student_id": student_id,
        "last_name": last_name,
        "first_name": first_name,
        "program": "IT",
        "year_level": 1,
        "status": status,
    }

REPO_ROOT = Path(__file__).resolve().parent.parent

STATIC_DIR = REPO_ROOT / "static"

def _declared_actions(source: str, attribute: str) -> set[str]:
    return set(re.findall(rf'{attribute}="([a-z][a-z-]*)"', source))

def _slip_identity(token: str) -> dict:
    """Compare slips by claim, not by raw text: iat/exp are second-resolution,
    so two requests that straddle a second legitimately mint different strings
    for the same clearance state."""
    claims = decode_clearance_slip_token(token)
    return {key: claims[key] for key in ("sub", "name", "prog", "fp")}

def _admin_token() -> str:
    return client.post(
        "/auth/login", json={"username": "registrar_admin", "password": "RegAdmin!2025"}
    ).json()["token"]
