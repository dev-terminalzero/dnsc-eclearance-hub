"""PDF report export and clearance-progress-bar coverage.

Kept in its own module so the PDF pipeline (ReportLab, document structure and
the CSV fallback path) can be exercised without touching the main suite's
shared fixtures.
"""

import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import api.main as main_module
from api.main import app
from core.database import Base, get_db
from core.models import (
    ClearanceRecord,
    ClearanceStatus,
    OfficeType,
    StaffUser,
    Student,
)
from security.crypto import hash_password
from services.report_pdf import build_clearance_pdf

PROJECT_ROOT = Path(__file__).resolve().parents[1]
STATIC_DIR = PROJECT_ROOT / "static"
ADMIN_AUTH = ("registrar_admin", "RegAdmin!2025")

TEST_ENGINE = create_engine(
    "sqlite:///:memory:",
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
)
TestingSessionLocal = sessionmaker(autocommit=False, autoflush=True, bind=TEST_ENGINE)


def _override_get_db():
    db = TestingSessionLocal()
    try:
        yield db
    finally:
        db.close()


@pytest.fixture(autouse=True)
def seeded_db():
    Base.metadata.create_all(bind=TEST_ENGINE)
    with TestingSessionLocal() as db:
        db.add_all(
            [
                StaffUser(
                    username="registrar_admin",
                    password_hash=hash_password("RegAdmin!2025"),
                    office=OfficeType.REGISTRAR,
                    is_admin=True,
                ),
                StaffUser(
                    username="library_staff",
                    password_hash=hash_password("LibPass!2025"),
                    office=OfficeType.LIBRARY,
                    is_admin=False,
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
                Student(
                    student_id="2025-00002",
                    full_name="MUÑOZ, Ana P.",
                    program_code="BSED",
                    program_name="Bachelor of Secondary Education",
                    year_level=2,
                    email="ana@dnsc.edu.ph",
                    academic_status="ENROLLED",
                    is_enrolled=True,
                ),
            ]
        )
        for office in OfficeType:
            db.add(
                ClearanceRecord(
                    student_id="2025-00001",
                    office=office,
                    status=ClearanceStatus.CLEARED,
                    remarks="Cleared by office",
                    updated_by="SYSTEM_TEST",
                )
            )
            db.add(
                ClearanceRecord(
                    student_id="2025-00002",
                    office=office,
                    status=(
                        ClearanceStatus.HOLD
                        if office == OfficeType.ACCOUNTING
                        else ClearanceStatus.CLEARED
                    ),
                    remarks=(
                        "Balance: PHP 1,250.00"
                        if office == OfficeType.ACCOUNTING
                        else "Cleared by office"
                    ),
                    updated_by="SYSTEM_TEST",
                )
            )
        db.commit()
    yield
    Base.metadata.drop_all(bind=TEST_ENGINE)


@pytest.fixture()
def client():
    # Restore the shared override instead of clearing it, so this fixture
    # cannot leak another module's database binding into later tests.
    previous = app.dependency_overrides.get(get_db)
    app.dependency_overrides[get_db] = _override_get_db
    yield TestClient(app)
    if previous is not None:
        app.dependency_overrides[get_db] = previous
    else:
        app.dependency_overrides.pop(get_db, None)


# ---------------------------------------------------------------------------
# PDF report export
# ---------------------------------------------------------------------------
def test_pdf_report_export_returns_pdf_document(client):
    response = client.get("/reports/registrar?format=pdf", auth=ADMIN_AUTH)

    assert response.status_code == 200
    assert response.headers["content-type"] == "application/pdf"
    assert response.headers["content-disposition"].startswith("attachment;")
    assert response.headers["content-disposition"].endswith('.pdf"')
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["x-report-rows"] == "2"

    body = response.content
    assert body.startswith(b"%PDF-")
    assert body.rstrip().endswith(b"%%EOF")
    assert b"/Title (DNSC Clearance Summary Report)" in body
    assert b"/Author (DNSC e-Clearance Hub)" in body


def test_pdf_report_supports_multiple_pages():
    records = [
        {
            "student_id": f"2025-{index:05d}",
            "masked_id": f"2025-***{index % 100:02d}",
            "name": f"STUDENT, Number {index}",
            "program": "BSIT",
            "year_level": (index % 4) + 1,
            "status": "CLEARED" if index % 2 else "HOLD",
            "fully_cleared": bool(index % 2),
        }
        for index in range(80)
    ]

    pdf = build_clearance_pdf(records, academic_year="2026-2027", semester="First Semester")

    assert pdf.startswith(b"%PDF-")
    page_counts = [int(match) for match in re.findall(rb"/Count (\d+)", pdf)]
    assert page_counts and max(page_counts) >= 2


def test_pdf_builder_survives_awkward_names_and_empty_input():
    awkward = [
        {
            "student_id": "2025-00003",
            "masked_id": "2025-***03",
            "name": '<b>MUÑOZ & "Sons"</b> \x07 张三 🙂',
            "program": "BSIT",
            "year_level": 1,
            "status": "HOLD",
            "fully_cleared": False,
        },
        {
            "student_id": "2025-00004",
            "masked_id": "2025-***04",
            "name": "A" * 400,
            "program": "BSED",
            "year_level": 4,
            "status": "CLEARED",
            "fully_cleared": True,
        },
    ]

    pdf = build_clearance_pdf(awkward)
    assert pdf.startswith(b"%PDF-")
    assert pdf.rstrip().endswith(b"%%EOF")

    empty_pdf = build_clearance_pdf([])
    assert empty_pdf.startswith(b"%PDF-")
    assert b"/Count 1" in empty_pdf


def test_pdf_report_requires_registrar_or_admin(client):
    anonymous = client.get("/reports/registrar?format=pdf")
    assert anonymous.status_code == 401

    other_office = client.get(
        "/reports/registrar?format=pdf", auth=("library_staff", "LibPass!2025")
    )
    assert other_office.status_code == 403


def test_report_format_rejects_unknown_values(client):
    response = client.get("/reports/registrar?format=docx", auth=ADMIN_AUTH)
    assert response.status_code == 422


def test_pdf_export_falls_back_to_csv_when_renderer_raises(client, monkeypatch):
    def _boom(*args, **kwargs):
        raise RuntimeError("reportlab exploded")

    monkeypatch.setattr(main_module, "build_clearance_pdf", _boom)

    response = client.get("/reports/registrar?format=pdf", auth=ADMIN_AUTH)

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/csv")
    assert response.headers["x-report-fallback"] == "csv"
    assert response.headers["x-report-requested-format"] == "pdf"
    assert response.headers["content-disposition"].endswith(".csv")
    assert "student_id,masked_id,name,program,year_level,status,fully_cleared" in response.text
    assert "2025-00001" in response.text


def test_pdf_export_falls_back_when_renderer_returns_non_pdf(client, monkeypatch):
    monkeypatch.setattr(main_module, "build_clearance_pdf", lambda *a, **k: b"<html>oops</html>")

    response = client.get("/reports/registrar?format=pdf", auth=ADMIN_AUTH)

    assert response.status_code == 200
    assert response.headers["x-report-fallback"] == "csv"
    assert "2025-00002" in response.text


# ---------------------------------------------------------------------------
# Front-end wiring for the clearance progress bar
# ---------------------------------------------------------------------------
def test_clearance_progress_bar_markup_and_styles_are_present():
    index_html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
    styles_css = (STATIC_DIR / "styles.css").read_text(encoding="utf-8")
    app_js = (STATIC_DIR / "app.js").read_text(encoding="utf-8")

    assert 'id="clearanceProgress"' in index_html
    assert 'role="progressbar"' in index_html
    assert 'aria-valuemax="4"' in index_html
    assert 'id="progressFill"' in index_html
    assert 'id="progressSteps"' in index_html

    assert ".progress-panel" in styles_css
    assert ".progress-fill" in styles_css
    assert ".progress-step.is-cleared" in styles_css
    assert ".progress-step.is-hold" in styles_css
    assert "prefers-reduced-motion" in styles_css

    assert "function renderClearanceProgress" in app_js
    assert "renderClearanceProgress(officesList)" in app_js
    assert "function resetClearanceProgress" in app_js
    assert "PROGRESS_OFFICE_ORDER" in app_js
