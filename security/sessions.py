"""Server-issued staff sessions (opaque bearer tokens)."""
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


def create_session(
    db: Session, username: str, ttl_minutes: int = DEFAULT_SESSION_TTL_MINUTES
) -> StaffSession:
    now = datetime.now(timezone.utc)
    session = StaffSession(
        token=secrets.token_urlsafe(32),
        username=username,
        created_at=now,
        expires_at=now + timedelta(minutes=ttl_minutes),
    )
    db.add(session)
    db.commit()
    db.refresh(session)
    return session


def get_session_staff(db: Session, token: str) -> StaffUser | None:
    session = db.scalar(select(StaffSession).where(StaffSession.token == token))
    if session is None:
        return None
    if as_utc(session.expires_at) <= datetime.now(timezone.utc):
        db.delete(session)
        db.commit()
        return None
    return db.scalar(select(StaffUser).where(StaffUser.username == session.username))


def revoke_session(db: Session, token: str) -> None:
    session = db.scalar(select(StaffSession).where(StaffSession.token == token))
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
