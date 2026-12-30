"""Short-lived, single-use Email OTP helpers for student verification."""
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
import hashlib
import hmac
import logging
import secrets
import smtplib

import jwt
from sqlalchemy import select
from sqlalchemy.orm import Session

from core.config import settings
from core.models import StudentOTP
from security.sessions import as_utc

logger = logging.getLogger(__name__)


def generate_otp_code() -> str:
    return f"{secrets.randbelow(1_000_000):06d}"


def hash_otp(student_id: str, code: str) -> str:
    payload = f"{settings.JWT_SECRET_KEY}:{student_id}:{code}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def create_student_otp(db: Session, student_id: str) -> tuple[str, datetime]:
    """Replace any existing OTP for student_id and return (plaintext_code, expires_at)."""
    for existing in db.scalars(
        select(StudentOTP).where(StudentOTP.student_id == student_id)
    ).all():
        db.delete(existing)

    code = generate_otp_code()
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(minutes=settings.OTP_TTL_MINUTES)

    otp = StudentOTP(
        student_id=student_id,
        code_hash=hash_otp(student_id, code),
        attempts=0,
        created_at=now,
        expires_at=expires_at,
    )
    db.add(otp)
    db.commit()
    return code, expires_at


def verify_student_otp(db: Session, student_id: str, code: str) -> bool:
    """Verify and consume a single-use OTP. Returns True only on valid match."""
    otp = db.scalar(
        select(StudentOTP)
        .where(StudentOTP.student_id == student_id)
        .order_by(StudentOTP.created_at.desc())
    )
    if otp is None:
        return False

    now = datetime.now(timezone.utc)
    if as_utc(otp.expires_at) <= now:
        db.delete(otp)
        db.commit()
        return False

    expected = hash_otp(student_id, code.strip())
    if hmac.compare_digest(otp.code_hash, expected):
        db.delete(otp)
        db.commit()
        return True

    otp.attempts += 1
    if otp.attempts >= settings.OTP_MAX_ATTEMPTS:
        db.delete(otp)
    db.commit()
    return False


def issue_otp_proof_token(student_id: str) -> tuple[str, int]:
    """Mint a short-lived JWT proving the student verified their email OTP.

    Returns ``(token, expires_in_seconds)``. The token is bound to one student
    ID and a distinct ``purpose`` claim so it can never be mistaken for a
    clearance slip or a staff session token.
    """
    now = datetime.now(timezone.utc)
    ttl_seconds = settings.OTP_TTL_MINUTES * 60
    payload = {
        "sub": student_id,
        "purpose": "student_email_otp",
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(seconds=ttl_seconds)).timestamp()),
        "iss": "DNSC_ECLEARANCE_HUB",
    }
    token = jwt.encode(payload, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)
    return token, ttl_seconds


def verify_otp_proof_token(token: str | None, student_id: str) -> bool:
    """Return True only for an unexpired OTP proof issued to this student."""
    if not token:
        return False
    try:
        claims = jwt.decode(
            token,
            settings.JWT_SECRET_KEY,
            algorithms=[settings.JWT_ALGORITHM],
            issuer="DNSC_ECLEARANCE_HUB",
        )
    except jwt.PyJWTError:
        return False
    return claims.get("purpose") == "student_email_otp" and claims.get("sub") == student_id


def send_otp_email(to_email: str, student_id: str, code: str) -> str:
    """Send OTP via SMTP, with a safe fallback when SMTP is unconfigured or fails.

    Returns 'smtp' when sent via SMTP, 'console' when logged in DEMO_MODE,
    or 'failed' when delivery could not complete.
    """
    if not settings.SMTP_HOST:
        if settings.DEMO_MODE:
            logger.info("[DEMO_MODE OTP] Student %s (%s): code=%s", student_id, to_email, code)
            return "console"
        logger.warning("SMTP_HOST is not configured; cannot deliver OTP for %s.", student_id)
        return "failed"

    msg = EmailMessage()
    msg["Subject"] = "DNSC e-Clearance Hub Verification Code"
    msg["From"] = settings.SMTP_FROM
    msg["To"] = to_email
    msg.set_content(
        f"Your DNSC e-Clearance Hub verification code is: {code}\n\n"
        f"This code expires in {settings.OTP_TTL_MINUTES} minutes. "
        "If you did not request this code, you can ignore this email."
    )

    try:
        with smtplib.SMTP(settings.SMTP_HOST, settings.SMTP_PORT, timeout=10) as server:
            if settings.SMTP_USE_TLS:
                server.starttls()
            if settings.SMTP_USER and settings.SMTP_PASSWORD:
                server.login(settings.SMTP_USER, settings.SMTP_PASSWORD)
            server.send_message(msg)
        return "smtp"
    except Exception as exc:
        logger.error("Failed to send OTP email for %s: %s", student_id, exc)
        if settings.DEMO_MODE:
            logger.info("[DEMO_MODE OTP FALLBACK] Student %s: code=%s", student_id, code)
            return "console"
        return "failed"
