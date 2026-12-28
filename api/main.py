import logging
import os
import re
import csv
import io
import xml.etree.ElementTree as StdET
from contextlib import asynccontextmanager
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Optional, Any
from fastapi import FastAPI, Depends, HTTPException, Request, status, Query, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse
from fastapi.security import (
    HTTPAuthorizationCredentials,
    HTTPBasic,
    HTTPBasicCredentials,
    HTTPBearer,
)
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from sqlalchemy import select, func
from sqlalchemy.orm import Session, selectinload
from core.config import JWT_SECRET_IS_EPHEMERAL, settings
from core.database import Base, engine, get_db, SessionLocal
from core.models import (
    Student,
    ClearanceRecord,
    StaffSession,
    StaffUser,
    IngestionRejectionLog,
    OfficeType,
    ClearanceStatus,
)
from security.crypto import (
    hash_password,
    verify_password,
    generate_clearance_slip_token,
    decode_clearance_slip_token,
    compute_state_fingerprint,
    mask_student_id,
)
from security.identity import identity_challenge_matches
from security.otp import (
    create_student_otp,
    send_otp_email,
    verify_student_otp,
)
from security.rate_limit import (
    client_ip,
    inquiry_rate_limiter,
    login_lockout,
    login_rate_limiter,
)
from security.sessions import (
    as_utc,
    create_session,
    get_session_staff,
    purge_expired_sessions,
    revoke_session,
)
from services.holidays import calculate_clearance_deadline, business_days_remaining
from importers.pipeline import (
    scan_drop_folder,
    fetch_all_registrar_students,
    process_registrar_records,
    upsert_clearance,
)
# ---------------------------------------------------------------------------
# Local Schemas (Avoids importing missing core.schemas)
# ---------------------------------------------------------------------------
class SignOffPayload(BaseModel):
    student_id: str
    # No default: a HOLD placed without remarks must not be recorded as
    # "Cleared through Hub UI".
    remarks: Optional[str] = None
    status: Optional[ClearanceStatus] = ClearanceStatus.CLEARED

class VerifySlipPayload(BaseModel):
    token: str

class LoginPayload(BaseModel):
    username: str
    password: str

# ---------------------------------------------------------------------------
# Initial Staff User Seeding
# ---------------------------------------------------------------------------
# Demo passwords are overridable through the environment so a deployment is
# not forced to keep well-known credentials in source control.
_STAFF_SEED_ROLES = [
    ("osa_officer", "OSA", "OsaPass!2025", False),
    ("library_staff", "LIBRARY", "LibPass!2025", False),
    ("accounting_staff", "ACCOUNTING", "AccPass!2025", False),
    ("registrar_admin", "REGISTRAR", "RegAdmin!2025", True),
]


def _seed_password_for(username: str, demo_password: str) -> str:
    env_name = f"STAFF_PASSWORD_{username.upper()}"
    return os.getenv(env_name, demo_password)


def _seed_initial_staff() -> None:
    """Seeds the 4 default staff roles on startup if the database is fresh."""
    Base.metadata.create_all(bind=engine)
    with SessionLocal() as db:
        count = db.scalar(select(func.count()).select_from(StaffUser))
        if count == 0:
            db.add_all([
                StaffUser(
                    username=username,
                    password_hash=hash_password(
                        _seed_password_for(username, demo_password)
                    ),
                    office=OfficeType[office],
                    is_admin=is_admin,
                )
                for username, office, demo_password, is_admin in _STAFF_SEED_ROLES
            ])
            db.commit()


def _log_security_warnings() -> None:
    """Surfacing insecure defaults beats failing silently in a demo."""
    logger = logging.getLogger("zenith.security")
    if JWT_SECRET_IS_EPHEMERAL:
        logger.warning(
            "JWT_SECRET_KEY is not set; an ephemeral per-process signing key was "
            "generated. Clearance slips will not survive a restart. Set "
            "JWT_SECRET_KEY in .env for stable signing."
        )
    if settings.using_demo_hmac_key:
        logger.warning(
            "STARTER_HMAC_KEY is the public starter-kit demo key. Set a unique "
            "key in .env before verifying real department drops."
        )
    if settings.using_demo_registrar_key:
        logger.warning(
            "REGISTRAR_API_KEY is the starter-kit demo key. Set a unique key in "
            ".env for production."
        )
    logger.warning(
        "Default staff accounts are seeded with demo passwords (override with "
        "STAFF_PASSWORD_<USERNAME>). Change them before any real deployment."
    )

def _cleanup_expired_sessions() -> None:
    with SessionLocal() as db:
        removed = purge_expired_sessions(db)
        if removed:
            logger.info("Purged %d expired staff session(s) on startup.", removed)

# ---------------------------------------------------------------------------
# Application Lifespan & Instance
# ---------------------------------------------------------------------------
@asynccontextmanager
async def lifespan(app: FastAPI):
    _log_security_warnings()
    await run_in_threadpool(_seed_initial_staff)
    await run_in_threadpool(_cleanup_expired_sessions)
    yield

app = FastAPI(
    title="DNSC e-Clearance Hub API",
    description="Backend Integration Engine for Davao del Norte State College",
    version="2.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

_SENSITIVE_PREFIXES = ("/auth/", "/students/", "/clearance/status/", "/reports/")


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault(
        "Permissions-Policy", "camera=(self), microphone=()"
    )
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'",
    )
    if request.url.path.startswith(_SENSITIVE_PREFIXES):
        response.headers["Cache-Control"] = "no-store"
    elif request.url.path.startswith("/static/"):
        response.headers.setdefault("Cache-Control", "public, max-age=86400")
    return response

static_dir = Path(__file__).parent.parent / "static"
if static_dir.exists():
    app.mount("/static", StaticFiles(directory=static_dir), name="static")

security_basic = HTTPBasic(auto_error=False)
security_bearer = HTTPBearer(auto_error=False)

@app.get("/", include_in_schema=False)
async def serve_index_ui():
    index_file = static_dir / "index.html"
    if index_file.exists():
        return FileResponse(index_file)
    return {"message": "DNSC e-Clearance Hub API is running."}

# ---------------------------------------------------------------------------
# Auth Helpers
# ---------------------------------------------------------------------------
def get_current_staff(
    basic_credentials: Optional[HTTPBasicCredentials] = Depends(security_basic),
    bearer_credentials: Optional[HTTPAuthorizationCredentials] = Depends(security_bearer),
    db: Session = Depends(get_db),
) -> StaffUser:
    """Accept either a server-issued bearer session or HTTP Basic auth.

    The browser UI uses bearer sessions so it never stores the staff password;
    scripts and curl continue to work with Basic auth.
    """
    if bearer_credentials is not None:
        user = get_session_staff(db, bearer_credentials.credentials)
        if user is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired session token",
                headers={"WWW-Authenticate": "Bearer"},
            )
        return user

    if basic_credentials is not None:
        user = db.scalar(
            select(StaffUser).where(StaffUser.username == basic_credentials.username)
        )
        if not user or not verify_password(
            basic_credentials.password, user.password_hash
        ):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid authentication credentials",
                headers={"WWW-Authenticate": "Basic"},
            )
        return user

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Not authenticated",
        headers={"WWW-Authenticate": "Basic"},
    )


# ---------------------------------------------------------------------------
# Session Auth (browser UI)
# ---------------------------------------------------------------------------
@app.get("/auth/demo-accounts")
def get_demo_accounts():
    """Return demo quick-fill credentials only when DEMO_MODE is enabled."""
    if not settings.DEMO_MODE:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Demo accounts endpoint is disabled.",
        )
    return {
        "accounts": {
            "registrar_admin": os.getenv("STAFF_PASSWORD_REGISTRAR_ADMIN", "RegAdmin!2025"),
            "library_staff": os.getenv("STAFF_PASSWORD_LIBRARY_STAFF", "LibPass!2025"),
            "accounting_staff": os.getenv("STAFF_PASSWORD_ACCOUNTING_STAFF", "AccPass!2025"),
            "osa_officer": os.getenv("STAFF_PASSWORD_OSA_OFFICER", "OsaPass!2025"),
        }
    }


@app.post("/auth/login")
def login(payload: LoginPayload, request: Request, db: Session = Depends(get_db)):
    login_rate_limiter.check(f"login:{client_ip(request)}")
    login_lockout.check(payload.username)
    user = db.scalar(select(StaffUser).where(StaffUser.username == payload.username))
    if not user or not verify_password(payload.password, user.password_hash):
        login_lockout.record_failure(payload.username)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication credentials",
        )
    login_lockout.record_success(payload.username)
    session = create_session(db, user.username)
    return {
        "token": session.token,
        "token_type": "bearer",
        "expires_at": as_utc(session.expires_at).isoformat(),
        "username": user.username,
        "office": user.office.value,
        "is_admin": user.is_admin,
    }


@app.post("/auth/logout")
def logout(
    bearer_credentials: Optional[HTTPAuthorizationCredentials] = Depends(security_bearer),
    db: Session = Depends(get_db),
):
    if bearer_credentials is not None:
        revoke_session(db, bearer_credentials.credentials)
    return {"status": "signed_out"}


def _require_identity_challenge(student: Student, auth_factor: Optional[str]) -> None:
    """401 unless the caller also knows the student's email or surname."""
    if not identity_challenge_matches(student, auth_factor):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=(
                "Identity verification challenge failed. Provide the student's "
                "registered institutional email or surname."
            ),
        )


def _academic_period(today: date) -> tuple[str, str]:
    """Derive the Philippine academic year (June-May) and semester label."""
    start_year = today.year if today.month >= 6 else today.year - 1
    academic_year = f"{start_year}-{start_year + 1}"
    if today.month in (6, 7, 8, 9, 10):
        semester = "First Semester"
    elif today.month in (11, 12, 1, 2, 3):
        semester = "Second Semester"
    else:
        semester = "Summer Term"
    return academic_year, semester


def _iso_from_timestamp(value: Any) -> Optional[str]:
    """Best-effort ISO conversion for JWT timestamp claims."""
    if value is None:
        return None
    try:
        return datetime.fromtimestamp(int(value), tz=timezone.utc).isoformat()
    except (TypeError, ValueError, OSError, OverflowError):
        return None


def _csv_safe(value: Any) -> str:
    """Neutralize spreadsheet formula injection in exported CSV cells."""
    text = str(value)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def _extract_amount_due(remarks: Optional[str]) -> float:
    """Extracts monetary dues (fines or balances) embedded in hold remarks."""
    if not remarks:
        return 0.0
    m = re.search(r"(?:Fines|Balance):\s*(?:PHP\s*)?([0-9,]+(?:\.[0-9]{1,2})?)", remarks, re.IGNORECASE)
    if m:
        try:
            return float(m.group(1).replace(",", ""))
        except ValueError:
            return 0.0
    return 0.0

def _resolve_office(office_id: str) -> OfficeType:
    try:
        return OfficeType[office_id.upper()]
    except (KeyError, AttributeError):
        try:
            return OfficeType(office_id.upper())
        except ValueError:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"Invalid office identifier '{office_id}'. Permitted: REGISTRAR, LIBRARY, ACCOUNTING, OSA"
            )

def _fetch_student_with_records(db: Session, student_id: str) -> Student | None:
    stmt = (
        select(Student)
        .options(selectinload(Student.clearance_records))
        .where(Student.student_id == student_id)
    )
    return db.scalar(stmt)

# ---------------------------------------------------------------------------
# Core Endpoints
# ---------------------------------------------------------------------------
@app.get("/health")
def health_check(db: Session = Depends(get_db)):
    student_count = db.scalar(select(func.count()).select_from(Student)) or 0
    return {
        "status": "healthy",
        "golden_record_students": student_count,
        "demo_mode": settings.DEMO_MODE,
    }

@app.get("/clearance/status/{student_id}")
async def get_clearance_status(
    student_id: str,
    request: Request,
    auth_factor: Optional[str] = Query(None, description="Registered DNSC institutional email or student surname for 2FA identity challenge"),
    db: Session = Depends(get_db),
):
    inquiry_rate_limiter.check(f"inquiry:{client_ip(request)}")
    student = db.scalar(
        select(Student).where(Student.student_id == student_id)
    )
    if not student:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Student record not found")

    # Knowledge-Based Identity Challenge: a Student ID alone is not enough to
    # disclose a clearance record. The caller must also present the student's
    # registered email or surname (exact match).
    _require_identity_challenge(student, auth_factor)

    records = db.scalars(
        select(ClearanceRecord).where(ClearanceRecord.student_id == student.student_id)
    ).all()

    records_by_office = {
        (r.office.value if hasattr(r.office, "value") else str(r.office)): r for r in records
    }

    academic_year, semester = _academic_period(date.today())

    # Calculate statutory SLA compliance target date (10 business days via Nager.Date API)
    days_remaining = 10
    try:
        deadline = await calculate_clearance_deadline(date.today(), business_days=10)
        deadline_str = deadline.isoformat() if hasattr(deadline, "isoformat") else str(deadline)
        days_remaining = await business_days_remaining(deadline)
    except Exception:
        import datetime as _dt
        deadline_str = (date.today() + _dt.timedelta(days=14)).isoformat()

    is_overall_cleared = len(records) > 0 and all(c.status == ClearanceStatus.CLEARED for c in records)
    clearance_token = None
    display_name = getattr(student, "full_name", None) or getattr(student, "name", None) or student.student_id
    prog_display = getattr(student, "program_code", None) or getattr(student, "program_name", "N/A")
    masked_id_str = mask_student_id(student.student_id)

    if is_overall_cleared:
        records_state = [
            (
                c.office.value if hasattr(c.office, "value") else str(c.office),
                c.status.value if hasattr(c.status, "value") else str(c.status),
                c.updated_at.isoformat() if c.updated_at else "",
            )
            for c in records
        ]
        state_fp = compute_state_fingerprint(records_state)
        clearance_token = generate_clearance_slip_token(student.student_id, display_name, prog_display, state_fp)

    office_views = []
    clearances_compat = []
    for off_enum in OfficeType:
        off_key = off_enum.value
        rec = records_by_office.get(off_key)
        if rec:
            st_val = rec.status.value if hasattr(rec.status, "value") else str(rec.status)
            remarks_val = rec.remarks or ""
            reason_val = remarks_val if st_val == "HOLD" else ("Pending office action" if st_val == "PENDING" else remarks_val)
            cleared_by_val = rec.updated_by if st_val == "CLEARED" else None
            cleared_at_val = rec.updated_at.isoformat() if (rec.updated_at and st_val == "CLEARED") else (rec.updated_at.isoformat() if rec.updated_at else None)

            amt_due = _extract_amount_due(remarks_val) if st_val == "HOLD" else 0.0
            office_views.append({
                "office": off_key,
                "status": st_val,
                "hold_reason": remarks_val if st_val == "HOLD" else None,
                "reason": reason_val,
                "remarks": remarks_val,
                "cleared_by": cleared_by_val,
                "cleared_at": cleared_at_val,
                "amount_due": amt_due,
                "updated_at": rec.updated_at.isoformat() if rec.updated_at else None,
            })
            clearances_compat.append({
                "office": off_key,
                "status": st_val,
                "reason": reason_val,
                "remarks": remarks_val,
                "amount_due": amt_due,
                "updated_at": rec.updated_at.isoformat() if rec.updated_at else None,
            })
        else:
            office_views.append({
                "office": off_key,
                "status": "PENDING",
                "hold_reason": None,
                "reason": "Pending office action",
                "remarks": "Pending office action",
                "cleared_by": None,
                "cleared_at": None,
                "amount_due": 0.0,
                "updated_at": None,
            })
            clearances_compat.append({
                "office": off_key,
                "status": "PENDING",
                "reason": "Pending office action",
                "remarks": "Pending office action",
                "amount_due": 0.0,
                "updated_at": None,
            })

    return {
        "student_id": student.student_id,
        "masked_id": masked_id_str,
        "name": display_name,
        "full_name": display_name,
        "program": prog_display,
        "year_level": getattr(student, "year_level", 1),
        "status": "CLEARED" if is_overall_cleared else "PENDING_HOLDS",
        "is_cleared": is_overall_cleared,
        "is_fully_cleared": is_overall_cleared,
        "is_overall_cleared": is_overall_cleared,
        "clearance_token": clearance_token,
        "clearance_slip_token": clearance_token,
        "target_completion_date": deadline_str,
        "clearance_deadline": deadline_str,
        "business_days_remaining": days_remaining,
        "offices": office_views,
        "clearances": clearances_compat,
        "academic_year": academic_year,
        "semester": semester,
    }

@app.get("/students/{student_id}/clearance")
async def get_student_clearance(
    student_id: str,
    request: Request,
    auth_factor: Optional[str] = Query(None, description="Registered DNSC institutional email or student surname"),
    db: Session = Depends(get_db),
):
    inquiry_rate_limiter.check(f"inquiry:{client_ip(request)}")
    student = await run_in_threadpool(_fetch_student_with_records, db, student_id)
    if not student:
        raise HTTPException(status_code=404, detail=f"Student ID '{student_id}' not found.")

    _require_identity_challenge(student, auth_factor)

    records_by_office = {r.office: r for r in student.clearance_records}
    office_views = []
    fingerprint_tuples = []

    for off in OfficeType:
        rec = records_by_office.get(off)
        if rec:
            office_views.append({
                "office": rec.office.value,
                "status": rec.status.value,
                "hold_reason": rec.remarks if rec.status == ClearanceStatus.HOLD else None,
                "remarks": rec.remarks,
                "cleared_by": rec.updated_by if rec.status == ClearanceStatus.CLEARED else None,
                "cleared_at": rec.updated_at.isoformat() if rec.updated_at else None,
            })
            fingerprint_tuples.append((rec.office.value, rec.status.value, rec.updated_at.isoformat()))
        else:
            office_views.append({
                "office": off.value,
                "status": "PENDING",
                "hold_reason": "Pending office review",
                "remarks": "Pending office review",
                "cleared_by": None,
                "cleared_at": None,
            })

    is_fully_cleared = (
        len(office_views) == len(OfficeType)
        and all(v["status"] == "CLEARED" for v in office_views)
    )

    slip_token = None
    if is_fully_cleared:
        fp = compute_state_fingerprint(fingerprint_tuples)
        slip_token = generate_clearance_slip_token(
            student.student_id, student.full_name, student.program_code, fp
        )

    deadline = await calculate_clearance_deadline(date.today(), business_days=10)
    deadline_str = deadline.isoformat() if hasattr(deadline, "isoformat") else str(deadline)
    days_remaining = await business_days_remaining(deadline)

    full_name = student.full_name or ""
    if "," in full_name:
        last_name_part, first_part = full_name.split(",", 1)
        first_name = first_part.strip().split()[0] if first_part.strip() else ""
        last_name = last_name_part.strip()
    else:
        name_parts = full_name.split()
        first_name = name_parts[0] if name_parts else ""
        last_name = name_parts[-1] if name_parts else ""

    return {
        "student_id": student.student_id,
        "masked_id": mask_student_id(student.student_id),
        "full_name": student.full_name,
        "first_name": first_name,
        "last_name": last_name,
        "program": student.program_code,
        "year_level": student.year_level,
        "is_enrolled": getattr(student, "is_enrolled", True),
        "academic_status": getattr(student, "academic_status", "Regular"),
        "is_cleared": is_fully_cleared,
        "is_fully_cleared": is_fully_cleared,
        "target_completion_date": deadline_str,
        "clearance_deadline": deadline_str,
        "business_days_remaining": days_remaining,
        "offices": office_views,
        "clearance_slip_token": slip_token,
    }


@app.get("/students/{student_id}/hold-summary")
def get_student_hold_summary(
    student_id: str,
    request: Request,
    auth_factor: Optional[str] = Query(None, description="Registered DNSC institutional email or student surname"),
    db: Session = Depends(get_db),
):
    inquiry_rate_limiter.check(f"inquiry:{client_ip(request)}")
    student = db.scalar(select(Student).where(Student.student_id == student_id))
    if not student:
        raise HTTPException(status_code=404, detail=f"Student {student_id} not found")
    _require_identity_challenge(student, auth_factor)
    records = db.scalars(select(ClearanceRecord).where(ClearanceRecord.student_id == student_id)).all()
    pending_count = sum(1 for r in records if r.status != ClearanceStatus.CLEARED)
    return {
        "student_id": student.student_id,
        "masked_id": mask_student_id(student.student_id),
        "pending_count": pending_count,
        "records": [
            {
                "office": r.office.value,
                "status": r.status.value,
                "remarks": r.remarks,
            }
            for r in records
        ],
    }


class OTPRequestPayload(BaseModel):
    student_id: str = Field(..., min_length=3, max_length=20)


class OTPVerifyPayload(BaseModel):
    student_id: str = Field(..., min_length=3, max_length=20)
    code: str = Field(..., min_length=6, max_length=6)


@app.post("/students/request-otp")
def request_student_otp(
    payload: OTPRequestPayload,
    request: Request,
    db: Session = Depends(get_db),
):
    """Send a short-lived 6-digit OTP to the student's registered email.

    Always returns a generic message to avoid student ID enumeration.
    """
    inquiry_rate_limiter.check(f"otp:{client_ip(request)}")
    student = db.scalar(select(Student).where(Student.student_id == payload.student_id.strip()))
    delivery = "skipped"
    if student and student.email:
        code, _expires_at = create_student_otp(db, student.student_id)
        delivery = send_otp_email(student.email, student.student_id, code)
    return {
        "message": "If the Student ID has a registered email, a verification code has been sent.",
        "expires_in_minutes": settings.OTP_TTL_MINUTES,
        "delivery": delivery if settings.DEMO_MODE else "sent",
    }


@app.post("/students/verify-otp")
def verify_student_otp_endpoint(
    payload: OTPVerifyPayload,
    request: Request,
    db: Session = Depends(get_db),
):
    """Verify a 6-digit single-use OTP for a student."""
    inquiry_rate_limiter.check(f"otp_verify:{client_ip(request)}")
    sid = payload.student_id.strip()
    if not verify_student_otp(db, sid, payload.code):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired verification code.",
        )
    return {
        "verified": True,
        "student_id": sid,
        "message": "Email OTP verified successfully.",
    }


@app.get("/offices/{office_id}/queue")
def get_office_queue(
    office_id: str,
    staff: StaffUser = Depends(get_current_staff),
    db: Session = Depends(get_db),
):
    target_office = _resolve_office(office_id)
    if staff.office != target_office and not staff.is_admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"User {staff.username} cannot view queue for {target_office.value}",
        )

    stmt = select(ClearanceRecord).where(
        ClearanceRecord.office == target_office,
        ClearanceRecord.status != ClearanceStatus.CLEARED,
    )
    records = db.scalars(stmt).all()

    # One query for all referenced students instead of one query per row.
    student_ids = {r.student_id for r in records}
    students = {
        s.student_id: s
        for s in db.scalars(
            select(Student).where(Student.student_id.in_(student_ids))
        ).all()
    } if student_ids else {}

    items = []
    for r in records:
        stu = students.get(r.student_id)
        amt = _extract_amount_due(r.remarks)
        items.append({
            "student_id": r.student_id,
            "masked_id": mask_student_id(r.student_id),
            "student_name": stu.full_name if stu else "Unknown Student",
            "program": stu.program_code if stu else "—",
            "office": target_office.value,
            "status": r.status.value,
            "hold_reason": r.remarks or "Active hold",
            "amount_due": round(amt, 2),
            "updated_by": r.updated_by,
            "updated_at": r.updated_at.isoformat() if r.updated_at else None,
        })
    return {"count": len(items), "items": items}

@app.post("/offices/{office_id}/sign-off")
def staff_sign_off(
    office_id: str,
    payload: SignOffPayload,
    staff: StaffUser = Depends(get_current_staff),
    db: Session = Depends(get_db),
):
    target_office = _resolve_office(office_id)
    if staff.office != target_office and not staff.is_admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"User {staff.username} is not authorized to sign off for {target_office.value}",
        )

    stmt = select(Student).where(Student.student_id == payload.student_id)
    student = db.scalar(stmt)
    if not student:
        raise HTTPException(status_code=404, detail=f"Student {payload.student_id} not found in Golden Record")

    new_status = payload.status or ClearanceStatus.CLEARED
    remarks = payload.remarks
    if remarks is None:
        # Never record a hold as "cleared"; use a neutral audit remark instead.
        remarks = (
            f"Cleared by {staff.username} via Hub UI"
            if new_status == ClearanceStatus.CLEARED
            else f"Hold placed by {staff.username}"
        )

    upsert_clearance(
        db=db,
        student_id=payload.student_id,
        office=target_office,
        status=new_status,
        remarks=remarks,
        updated_by=staff.username,
    )
    db.commit()

    return {
        "status": "success",
        "student_id": payload.student_id,
        "masked_id": mask_student_id(payload.student_id),
        "office": target_office.value,
        "new_status": new_status.value,
        "remarks": remarks,
        "cleared_by": staff.username,
    }

# POST-only: a clearance token must never travel in a URL query string,
# where it would be captured by browser history, Referer headers and logs.
@app.post("/verify-slip")
def verify_clearance_slip(
    payload: VerifySlipPayload,
    db: Session = Depends(get_db),
):
    actual_token = payload.token
    if not actual_token:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Token is required")

    try:
        claims = decode_clearance_slip_token(actual_token)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Cryptographic Verification Failed: {str(exc)}"
        )

    student_id = claims.get("sub")
    if not student_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cryptographic Verification Failed: token is missing the student subject",
        )
    stmt = select(ClearanceRecord).where(ClearanceRecord.student_id == student_id)
    records = db.scalars(stmt).all()

    if len(records) != len(OfficeType) or any(r.status != ClearanceStatus.CLEARED for r in records):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Clearance slip revoked: one or more offices are no longer CLEARED.",
        )

    live_fp = compute_state_fingerprint(
        [(r.office.value, r.status.value, r.updated_at.isoformat()) for r in records]
    )
    if live_fp != claims.get("fp"):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Clearance slip state fingerprint mismatch: Records modified after issuance.",
        )

    return {
        "valid": True,
        "status": "VALID",
        "message": "Clearance Certificate is Authentic and Cryptographically Valid",
        "student_id": student_id,
        "masked_id": mask_student_id(student_id),
        "student_name": claims.get("name", "Unknown"),
        "program": claims.get("prog", claims.get("program", "Unknown")),
        "issued_at": _iso_from_timestamp(claims.get("iat")) or date.today().isoformat(),
        "expires_at": _iso_from_timestamp(claims.get("exp")) or date.today().isoformat(),
        "state_fingerprint": live_fp,
    }

@app.get("/admin/quarantine-log")
def get_quarantine_log(
    staff: StaffUser = Depends(get_current_staff),
    db: Session = Depends(get_db),
):
    if not staff.is_admin:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Admin privileges required")
    rejections = db.scalars(
        select(IngestionRejectionLog).order_by(IngestionRejectionLog.created_at.desc()).limit(50)
    ).all()
    return [
        {
            "id": r.id,
            "office": r.source,
            "source_identifier": r.raw_payload or "N/A",
            "rejection_reason": r.reason,
            "created_at": r.created_at.isoformat() if r.created_at else None,
        }
        for r in rejections
    ]

@app.get("/admin/audit-logs")
def get_clearance_audit_logs(
    limit: int = Query(200, ge=1, le=1000),
    staff: StaffUser = Depends(get_current_staff),
    db: Session = Depends(get_db),
):
    if not staff.is_admin:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Admin privileges required")
    records = db.scalars(
        select(ClearanceRecord).order_by(ClearanceRecord.updated_at.desc()).limit(limit)
    ).all()
    trail = [
        {
            "student_id": r.student_id,
            "masked_student_id": mask_student_id(r.student_id),
            "office": r.office.value,
            "status": r.status.value,
            "remarks": r.remarks,
            "updated_by": r.updated_by,
            "updated_at": r.updated_at.isoformat() if r.updated_at else None,
        }
        for r in records
    ]
    return {"clearance_audit_trail": trail}

@app.post("/admin/trigger-import")
async def trigger_import_pipeline(
    poll_registrar: bool = True,
    staff: StaffUser = Depends(get_current_staff),
    db: Session = Depends(get_db),
):
    if not staff.is_admin:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Admin privileges required")

    raw_students: list = []
    reg_error: Optional[str] = None
    if poll_registrar:
        try:
            raw_students = await fetch_all_registrar_students()
            reg_stats = await run_in_threadpool(process_registrar_records, db, raw_students)
        except Exception as exc:
            # An upstream outage must not abort the drop-folder scan; report it
            # in the response instead of failing the whole request.
            reg_error = str(exc)
            reg_stats = {"error": reg_error}
    else:
        reg_stats = {"skipped": True}

    drop_stats = await run_in_threadpool(scan_drop_folder, db)
    total_holds = db.scalar(
        select(func.count()).select_from(ClearanceRecord).where(ClearanceRecord.status != ClearanceStatus.CLEARED)
    ) or 0
    total_students = db.scalar(select(func.count()).select_from(Student)) or 0
    total_lib = db.scalar(
        select(func.count()).select_from(ClearanceRecord).where(ClearanceRecord.office == OfficeType.LIBRARY)
    ) or 0
    total_acc = db.scalar(
        select(func.count()).select_from(ClearanceRecord).where(ClearanceRecord.office == OfficeType.ACCOUNTING)
    ) or 0

    # The pipeline reports {"processed": n, "rejected": m} per file. Key the
    # totals off the actual contract instead of the legacy "ingested" names.
    lib_processed = sum(
        v.get("processed", 0) for k, v in drop_stats.items() if k.lower().endswith(".xml")
    )
    acc_processed = sum(
        v.get("processed", 0) for k, v in drop_stats.items() if k.lower().endswith(".csv")
    )
    lib_rejected = sum(
        v.get("rejected", 0) for k, v in drop_stats.items() if k.lower().endswith(".xml")
    )
    acc_rejected = sum(
        v.get("rejected", 0) for k, v in drop_stats.items() if k.lower().endswith(".csv")
    )
    # If the files were already moved to processed/ on an earlier run, fall
    # back to the persisted totals so the admin UI still shows meaningful data.
    lib_count = lib_processed if lib_processed > 0 else total_lib
    acc_count = acc_processed if acc_processed > 0 else total_acc
    reg_count = reg_stats.get("processed", 0) if not reg_error else 0
    reg_rejected = reg_stats.get("rejected", 0) if not reg_error else 0
    hold_summary = {}
    for off in OfficeType:
        cnt = db.scalar(
            select(func.count()).select_from(ClearanceRecord).where(
                ClearanceRecord.office == off,
                ClearanceRecord.status != ClearanceStatus.CLEARED,
            )
        )
        hold_summary[off.value] = cnt or 0
    return {
        "status": "success",
        "registrar": {
            "imported_count": reg_count,
            "synced": reg_count,
            "rejected_count": reg_rejected,
            "total_fetched": len(raw_students),
            "error": reg_error,
            "skipped": bool(reg_stats.get("skipped")),
        },
        "library": {
            "records_processed": lib_count,
            "ingested": lib_count,
            "rejected": lib_rejected,
        },
        "accounting": {
            "records_processed": acc_count,
            "ingested": acc_count,
            "rejected": acc_rejected,
        },
        "drop_folder": drop_stats,
        "total_students": total_students,
        "total_library": total_lib,
        "total_accounting": total_acc,
        "total_holds": total_holds,
        "hold_summary_by_office": hold_summary,
    }
def _require_report_access(staff: StaffUser) -> None:
    if not staff.is_admin and staff.office != OfficeType.REGISTRAR:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Registrar or administrator privileges required",
        )


@app.get("/reports/clearance-summary")
@app.get("/reports/registrar")
def export_reports(
    format: str = Query("json", pattern="^(json|csv|xml)$"),
    staff: StaffUser = Depends(get_current_staff),
    db: Session = Depends(get_db),
):
    _require_report_access(staff)
    students = db.scalars(
        select(Student).options(selectinload(Student.clearance_records)).order_by(Student.student_id)
    ).all()
    records = []
    for s in students:
        status_map = {r.office.value: r.status.value for r in s.clearance_records}
        is_cleared = len(status_map) > 0 and all(status_map.get(o.value) == "CLEARED" for o in OfficeType)
        records.append({
            "student_id": s.student_id,
            "masked_id": mask_student_id(s.student_id),
            "name": s.full_name,
            "program": s.program_code,
            "year_level": s.year_level,
            "status": "CLEARED" if is_cleared else "HOLD",
            "fully_cleared": is_cleared,
        })
    if format == "csv":
        out = io.StringIO()
        fieldnames = ["student_id", "masked_id", "name", "program", "year_level", "status", "fully_cleared"]
        w = csv.DictWriter(out, fieldnames=fieldnames)
        w.writeheader()
        for r in records:
            w.writerow({k: _csv_safe(r[k]) for k in fieldnames})
        return Response(content="\ufeff" + out.getvalue(), media_type="text/csv; charset=utf-8", headers={"Content-Disposition": "attachment; filename=dnsc_clearance_summary_2026.csv"})
    if format == "xml":
        root = StdET.Element("ClearanceReport")
        for r in records:
            el = StdET.SubElement(root, "Student", id=r["student_id"], masked=r["masked_id"])
            for k, v in r.items():
                c = StdET.SubElement(el, k)
                c.text = str(v)
        return Response(content=StdET.tostring(root, encoding="utf-8"), media_type="application/xml")
    return {"records": records}
