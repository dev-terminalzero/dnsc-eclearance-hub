import hashlib
import hmac
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
import bcrypt
import jwt
from core.config import settings


class SecurityError(Exception):
    pass


def hash_password(plain_password: str) -> str:
    """R12: Pre-hashes with SHA-256 to prevent bcrypt 72-byte truncation."""
    pre_hashed = hashlib.sha256(plain_password.encode("utf-8")).hexdigest().encode("ascii")
    salt = bcrypt.gensalt(rounds=12)
    return bcrypt.hashpw(pre_hashed, salt).decode("ascii")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    pre_hashed = hashlib.sha256(plain_password.encode("utf-8")).hexdigest().encode("ascii")
    try:
        return bcrypt.checkpw(pre_hashed, hashed_password.encode("ascii"))
    except (ValueError, TypeError):
        # A malformed/unknown hash format must fail closed as "wrong password",
        # not surface as a 500 Internal Server Error.
        return False


def verify_drop_file_manifest(file_path: Path, manifest_path: Path) -> bytes:
    """Verify a drop-folder payload against its signed manifest.

    Step 1: verify the HMAC signature over the canonicalised manifest JSON
    (everything except ``signature`` itself).
    Step 2: verify the SHA-256 of the payload file matches the manifest's
    ``sha256``.
    Both comparisons are constant-time.
    """
    if not file_path.exists() or not manifest_path.exists():
        raise SecurityError(f"Missing payload or manifest file for {file_path.name}")

    try:
        manifest_data = json.loads(manifest_path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise SecurityError(f"Malformed manifest JSON {manifest_path.name}: {exc}") from exc

    if not isinstance(manifest_data, dict):
        raise SecurityError(f"Manifest {manifest_path.name} is not a JSON object")

    required_keys = {"file", "source", "sha256", "signature"}
    if not required_keys.issubset(manifest_data.keys()):
        raise SecurityError(f"Manifest {manifest_path.name} missing required contract keys: {required_keys}")

    if manifest_data["file"] != file_path.name:
        raise SecurityError(
            f"Manifest file mismatch: declared {manifest_data['file']}, found {file_path.name}"
        )

    # Step 1: Canonicalize manifest body without 'signature'
    body = json.dumps(
        {k: v for k, v in manifest_data.items() if k != "signature"},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")

    key = settings.STARTER_HMAC_KEY.encode("utf-8")
    expected_sig = hmac.new(key, body, hashlib.sha256).hexdigest()

    signature = manifest_data["signature"]
    if not isinstance(signature, str) or not hmac.compare_digest(expected_sig, signature):
        raise SecurityError(f"REJECTED {file_path.name}: manifest signature invalid")

    # Step 2: Verify raw file SHA-256 digest (constant-time, like the signature)
    raw_bytes = file_path.read_bytes()
    computed_file_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    declared_sha256 = manifest_data["sha256"]

    if not isinstance(declared_sha256, str) or not hmac.compare_digest(
        computed_file_sha256, declared_sha256
    ):
        raise SecurityError(f"REJECTED {file_path.name}: file altered after signing (hash mismatch)")

    return raw_bytes


def read_drop_manifest(manifest_path: Path) -> dict[str, Any]:
    """Read a drop manifest after its HMAC signature has been verified."""
    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise SecurityError(f"Malformed manifest JSON {manifest_path.name}: {exc}") from exc
    if not isinstance(data, dict):
        raise SecurityError(f"Manifest {manifest_path.name} is not a JSON object")
    return data


def validate_drop_manifest_freshness(
    manifest_data: dict[str, Any], max_age_seconds: int | None = None
) -> None:
    """Bound the lifetime of signed drops that include ``issued_at``.

    Manifests without ``issued_at`` (legacy Starter Kit bundles) are still
    single-use via the consumed-signature ledger in the importer.
    """
    issued_at = manifest_data.get("issued_at")
    if not issued_at:
        return
    if not isinstance(issued_at, str):
        raise SecurityError("Manifest issued_at must be an ISO-8601 timestamp string")
    try:
        issued = datetime.fromisoformat(issued_at.replace("Z", "+00:00"))
    except ValueError as exc:
        raise SecurityError("Manifest issued_at is not a valid ISO-8601 timestamp") from exc
    if issued.tzinfo is None:
        issued = issued.replace(tzinfo=timezone.utc)

    age = (datetime.now(timezone.utc) - issued).total_seconds()
    max_age = (
        settings.DROP_MANIFEST_MAX_AGE_SECONDS if max_age_seconds is None else max_age_seconds
    )
    if age > max_age:
        raise SecurityError(f"REJECTED {manifest_data.get('file', 'drop')}: signed manifest expired")
    if age < -300:
        raise SecurityError(
            f"REJECTED {manifest_data.get('file', 'drop')}: signed manifest dated in the future"
        )


# Alias for backward compatibility
verify_file_manifest = verify_drop_file_manifest


def generate_clearance_slip_token(
    student_id: str, full_name: str, program: str, state_fingerprint: str
) -> str:
    """R15: Cryptographic JWT slip with state fingerprint."""
    now = datetime.now(timezone.utc)
    payload = {
        "sub": student_id,
        "name": full_name,
        "prog": program,
        "fp": state_fingerprint,
        "iat": int(now.timestamp()),
        "exp": int(
            (now + timedelta(days=settings.JWT_EXPIRATION_DAYS)).timestamp()
        ),
        "iss": "DNSC_ECLEARANCE_HUB",
    }
    return jwt.encode(payload, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)


def decode_clearance_slip_token(token: str) -> dict[str, Any]:
    try:
        return jwt.decode(
            token,
            settings.JWT_SECRET_KEY,
            algorithms=[settings.JWT_ALGORITHM],
            issuer="DNSC_ECLEARANCE_HUB",
        )
    except jwt.PyJWTError as exc:
        raise SecurityError(f"Invalid or expired clearance slip token: {exc}") from exc


def fingerprint_timestamp(value: datetime | None) -> str:
    """Render a clearance timestamp so every backend and session agrees.

    SQLite hands back naive datetimes while PostgreSQL returns timezone-aware
    ones, and a row created inside the current transaction is still aware. A
    raw ``isoformat()`` therefore differs for the *same* instant ("...+00:00"
    versus no offset), which would make a freshly minted slip fail its own
    integrity check. Normalise to naive UTC with a fixed precision instead.
    """
    if value is None:
        return ""
    if value.tzinfo is not None:
        value = value.astimezone(timezone.utc).replace(tzinfo=None)
    return value.isoformat(timespec="microseconds")


def compute_state_fingerprint(records: list[tuple[str, str, str]]) -> str:
    canonical_str = "|".join(f"{o}:{s}:{t}" for o, s, t in sorted(records))
    return hashlib.sha256(canonical_str.encode("utf-8")).hexdigest()[:32]

def mask_student_id(student_id: str) -> str:
    """Masks a student ID (e.g., '2026-29417' -> '2026-***17') for privacy-safe logging (R12)."""
    cleaned = str(student_id).strip()
    if len(cleaned) == 10 and "-" in cleaned:
        return f"{cleaned[:5]}***{cleaned[-2:]}"
    if len(cleaned) > 4:
        return "*" * (len(cleaned) - 2) + cleaned[-2:]
    return "***"
