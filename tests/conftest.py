"""Fixtures that apply to every test module.

The engine, the dependency override and the TestClient live in
``tests/support.py`` so test modules can import them directly; only the
per-test fixtures belong here.
"""
import os

# Isolate the suite from a developer's local .env file: this must run before
# api.main / support import core.config, whose Settings defaults are frozen
# at import time. Explicit process env vars (CI, TEST_DATABASE_URL) still apply.
os.environ["DNSC_DISABLE_DOTENV"] = "1"

import pytest

import api.main as main_module
from core.database import Base
from core.models import (
    Student,
    ClearanceRecord,
    OfficeType,
    ClearanceStatus,
    StaffUser,
)
from security.crypto import hash_password

from support import TEST_ENGINE, TestingSessionLocal


@pytest.fixture(autouse=True)
def setup_test_db():
    Base.metadata.create_all(bind=TEST_ENGINE)
    with TestingSessionLocal() as db:
        db.add_all(
            [
                StaffUser(
                    username="osa_officer",
                    password_hash=hash_password("OsaPass!2025"),
                    office=OfficeType.OSA,
                    is_admin=False,
                ),
                StaffUser(
                    username="library_staff",
                    password_hash=hash_password("LibPass!2025"),
                    office=OfficeType.LIBRARY,
                    is_admin=False,
                ),
                StaffUser(
                    username="registrar_admin",
                    password_hash=hash_password("RegAdmin!2025"),
                    office=OfficeType.REGISTRAR,
                    is_admin=True,
                ),
                Student(
                    student_id="2025-00001",
                    full_name="DELA CRUZ, Juan M.",
                    program_code="BSIT",
                    program_name="Bachelor of Science in Information Technology",
                    year_level=3,
                    email="juan@dnsc.edu.ph",
                    academic_status="ENROLLED",
                    is_enrolled=True,
                ),
            ]
        )
        for off in OfficeType:
            st = ClearanceStatus.CLEARED if off != OfficeType.OSA else ClearanceStatus.PENDING
            db.add(
                ClearanceRecord(
                    student_id="2025-00001",
                    office=off,
                    status=st,
                    remarks="Seeded status",
                    updated_by="SYSTEM_TEST",
                )
            )
        db.commit()
    yield
    Base.metadata.drop_all(bind=TEST_ENGINE)


@pytest.fixture(autouse=True)
def reset_holiday_caches():
    """Holiday caches are process-global; isolate every test."""
    import services.holidays as holidays_module

    holidays_module._HOLIDAY_CACHE.clear()
    holidays_module._FALLBACK_CACHE.clear()
    yield
    holidays_module._HOLIDAY_CACHE.clear()
    holidays_module._FALLBACK_CACHE.clear()


@pytest.fixture(autouse=True)
def reset_auth_throttles():
    """Rate limiters and lockouts are process-global; isolate every test."""
    limiters = (
        main_module.login_lockout,
        main_module.login_rate_limiter,
        main_module.auth_failure_limiter,
        main_module.inquiry_rate_limiter,
    )
    for limiter in limiters:
        limiter.reset()
    yield
    for limiter in limiters:
        limiter.reset()
