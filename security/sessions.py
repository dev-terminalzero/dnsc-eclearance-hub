"""Server-issued staff sessions (opaque bearer tokens).

Only a SHA-256 digest of each bearer token is persisted. The plaintext token is
returned to the caller exactly once, at login, so a database dump, backup or
read-only replica leak cannot be replayed as a live staff session.
"""
import hashlib
import secrets
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from core.models import StaffSession, StaffUser

DEFAULT_SESSION_TTL_MINUTES = 480  # 8 hours


def as_utc(value: datetime) -> datetime:
    """SQLite returns naive datetimes; normalize before comparing."""
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def hash_session_token(token: str) -> str:
    """Digest a bearer token so the stored value is useless on its own.

    A plain SHA-256 is sufficient here: tokens are 256 bits of ``secrets``
    entropy, so there is nothing to dictionary-attack, and the digest never
    leaves the database.
    """
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def create_session(
    db: Session, username: str, ttl_minutes: int = DEFAULT_SESSION_TTL_MINUTES
) -> tuple[str, StaffSession]:
    """Create a staff session and return ``(plaintext_token, session_row)``.

    The plaintext token is the only copy the client will ever hold; the row
    stores just its digest.
    """
    plaintext_token = secrets.token_urlsafe(32)
    now = datetime.now(timezone.utc)
    session = StaffSession(
        token=hash_session_token(plaintext_token),
        username=username,
        created_at=now,
        expires_at=now + timedelta(minutes=ttl_minutes),
    )
    db.add(session)
    db.commit()
    db.refresh(session)
    return plaintext_token, session


def get_session_staff(db: Session, token: str) -> StaffUser | None:
    if not token:
        return None
    session = db.scalar(
        select(StaffSession).where(StaffSession.token == hash_session_token(token))
    )
    if session is None:
        return None
    if as_utc(session.expires_at) <= datetime.now(timezone.utc):
        db.delete(session)
        db.commit()
        return None
    return db.scalar(select(StaffUser).where(StaffUser.username == session.username))


def revoke_session(db: Session, token: str) -> None:
    if not token:
        return
    session = db.scalar(
        select(StaffSession).where(StaffSession.token == hash_session_token(token))
    )
    if session is not None:
        db.delete(session)
        db.commit()


def purge_expired_sessions(db: Session) -> int:
    """Delete all expired StaffSession rows and return the number removed."""
    now = datetime.now(timezone.utc)
    expired = [
        s for s in db.scalars(select(StaffSession)).all()
        if as_utc(s.expires_at) <= now
    ]
    for s in expired:
        db.delete(s)
    if expired:
        db.commit()
    return len(expired)
