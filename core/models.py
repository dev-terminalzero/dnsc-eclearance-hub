import enum
from datetime import datetime, timezone
from sqlalchemy import (
    String,
    Integer,
    Boolean,
    DateTime,
    Enum,
    ForeignKey,
    UniqueConstraint,
    Index,
    Text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship
from core.database import Base


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class OfficeType(str, enum.Enum):
    REGISTRAR = "REGISTRAR"
    LIBRARY = "LIBRARY"
    ACCOUNTING = "ACCOUNTING"
    OSA = "OSA"


class ClearanceStatus(str, enum.Enum):
    CLEARED = "CLEARED"
    PENDING = "PENDING"
    HOLD = "HOLD"


class Student(Base):
    __tablename__ = "students"

    student_id: Mapped[str] = mapped_column(String(20), primary_key=True)
    full_name: Mapped[str] = mapped_column(String(120), nullable=False)
    program_code: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    program_name: Mapped[str] = mapped_column(String(150), nullable=False)
    year_level: Mapped[int] = mapped_column(Integer, nullable=False)
    email: Mapped[str | None] = mapped_column(String(120), nullable=True)
    academic_status: Mapped[str] = mapped_column(String(20), default="ENROLLED", nullable=False)
    is_enrolled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, onupdate=utc_now)

    clearance_records: Mapped[list["ClearanceRecord"]] = relationship(
        "ClearanceRecord", back_populates="student", cascade="all, delete-orphan"
    )


class ClearanceRecord(Base):
    __tablename__ = "clearance_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    student_id: Mapped[str] = mapped_column(
        String(20), ForeignKey("students.student_id", ondelete="CASCADE"), nullable=False
    )
    office: Mapped[OfficeType] = mapped_column(Enum(OfficeType), nullable=False)
    status: Mapped[ClearanceStatus] = mapped_column(
        Enum(ClearanceStatus), default=ClearanceStatus.PENDING, nullable=False
    )
    remarks: Mapped[str | None] = mapped_column(String(255), nullable=True)
    updated_by: Mapped[str] = mapped_column(String(60), default="SYSTEM_IMPORT", nullable=False)
    # Set when a staff member places a HOLD so authoritative imports cannot
    # silently clear it (and revoke a valid clearance slip). A staff CLEARED
    # sign-off releases the override.
    manual_override: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, onupdate=utc_now)

    student: Mapped["Student"] = relationship("Student", back_populates="clearance_records")

    __table_args__ = (
        UniqueConstraint("student_id", "office", name="uq_student_office"),
        Index("ix_clearance_student_status", "student_id", "status"),
        Index("ix_clearance_office_status", "office", "status"),
    )


class IngestedDrop(Base):
    """Single-use ledger of verified signed drop manifests (C4 replay defence).

    The HMAC signature covers the full manifest body (including its nonce and
    issued_at), so recording it makes an already-ingested bundle impossible to
    replay even after it has been moved to ``processed/`` or deleted.
    """

    __tablename__ = "ingested_drops"

    signature: Mapped[str] = mapped_column(String(64), primary_key=True)
    file_name: Mapped[str] = mapped_column(String(255), nullable=False)
    source: Mapped[str] = mapped_column(String(30), nullable=False)
    nonce: Mapped[str | None] = mapped_column(String(64), nullable=True)
    ingested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)


class ClearanceAuditEvent(Base):
    """Append-only history of every clearance change (H9).

    ClearanceRecord holds only current state, so overwrites left no timeline.
    Each insert into this table is a durable audit event; rows are never
    updated or deleted by the application. Kept without a student FK so the
    history survives a Golden Record deletion.
    """

    __tablename__ = "clearance_audit_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    student_id: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    office: Mapped[OfficeType] = mapped_column(Enum(OfficeType), nullable=False)
    old_status: Mapped[ClearanceStatus | None] = mapped_column(Enum(ClearanceStatus), nullable=True)
    new_status: Mapped[ClearanceStatus] = mapped_column(Enum(ClearanceStatus), nullable=False)
    remarks: Mapped[str | None] = mapped_column(String(255), nullable=True)
    updated_by: Mapped[str] = mapped_column(String(60), nullable=False)
    changed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False, index=True)


class IngestionRejectionLog(Base):
    __tablename__ = "ingestion_rejections"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    source: Mapped[str] = mapped_column(String(30), nullable=False, index=True)
    raw_payload: Mapped[str] = mapped_column(Text, nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, index=True)


class StaffUser(Base):
    __tablename__ = "staff_users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(50), unique=True, nullable=False, index=True)
    password_hash: Mapped[str] = mapped_column(String(128), nullable=False)
    office: Mapped[OfficeType] = mapped_column(Enum(OfficeType), nullable=False)
    is_admin: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)


class StaffSession(Base):
    """Server-issued bearer session for staff UI logins.

    The browser stores only this opaque token, never the staff password.
    """

    __tablename__ = "staff_sessions"

    token: Mapped[str] = mapped_column(String(64), primary_key=True)
    username: Mapped[str] = mapped_column(
        String(50),
        ForeignKey("staff_users.username", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)


class StudentOTP(Base):
    """Short-lived, single-use hashed email OTP for student verification."""

    __tablename__ = "student_otps"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    student_id: Mapped[str] = mapped_column(
        String(20),
        ForeignKey("students.student_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    code_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)