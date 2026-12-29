import hashlib
import hmac
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
import pytest

from core.config import settings
from security.crypto import (
    hash_password,
    verify_password,
    verify_drop_file_manifest,
    generate_clearance_slip_token,
    decode_clearance_slip_token,
    compute_state_fingerprint,
    fingerprint_timestamp,
    mask_student_id,
    SecurityError,
)
from security.identity import identity_challenge_matches

from support import (
    _sample_student,
    _use_test_hmac_key,
    client,
)


def test_password_hashing():
    hashed = hash_password("Secret123!")
    assert verify_password("Secret123!", hashed) is True
    assert verify_password("WrongPass", hashed) is False

def test_student_id_masking():
    assert mask_student_id("2026-29417") == "2026-***17"
    assert mask_student_id("123") == "***"

def test_hmac_manifest_verification(tmp_path: Path):
    payload_file = tmp_path / "sample.csv"
    payload_bytes = b"StudentNo,Name\n2025-00001,Test\n"
    payload_file.write_bytes(payload_bytes)
    sha256_hex = hashlib.sha256(payload_bytes).hexdigest()

    manifest_dict = {
        "file": "sample.csv",
        "source": "ACCOUNTING",
        "sha256": sha256_hex,
    }
    body = json.dumps(manifest_dict, sort_keys=True, separators=(",", ":")).encode("utf-8")
    sig = hmac.new(settings.STARTER_HMAC_KEY.encode("utf-8"), body, hashlib.sha256).hexdigest()
    manifest_dict["signature"] = sig

    manifest_file = tmp_path / "sample.csv.manifest.json"
    manifest_file.write_text(json.dumps(manifest_dict), encoding="utf-8")

    verified = verify_drop_file_manifest(payload_file, manifest_file)
    assert verified == payload_bytes

    payload_file.write_bytes(b"TAMPERED")
    with pytest.raises(SecurityError):
        verify_drop_file_manifest(payload_file, manifest_file)

def test_clearance_slip_jwt_and_fingerprint():
    fp = compute_state_fingerprint([("REGISTRAR", "CLEARED", "2025-01-01T00:00:00Z")])
    token = generate_clearance_slip_token("2025-00001", "DELA CRUZ, Juan M.", "BSIT", fp)
    decoded = decode_clearance_slip_token(token)
    assert decoded["sub"] == "2025-00001"
    assert decoded["fp"] == fp

def test_identity_challenge_exact_match_only():
    student = _sample_student()
    assert identity_challenge_matches(student, "juan@dnsc.edu.ph") is True
    assert identity_challenge_matches(student, "DELA CRUZ") is True
    assert identity_challenge_matches(student, "dela cruz") is True
    assert identity_challenge_matches(student, "DELA CRUZ, Juan M.") is True
    # A single character, a fragment, or a first name must not be enough.
    assert identity_challenge_matches(student, "a") is False
    assert identity_challenge_matches(student, "juan") is False
    assert identity_challenge_matches(student, "cruz") is False
    assert identity_challenge_matches(student, "") is False
    assert identity_challenge_matches(student, None) is False

def test_verify_slip_rejects_token_without_subject():
    import jwt as pyjwt

    now = int(datetime.now(timezone.utc).timestamp())
    token = pyjwt.encode(
        {"iat": now, "exp": now + 3600, "iss": "DNSC_ECLEARANCE_HUB"},
        settings.JWT_SECRET_KEY,
        algorithm=settings.JWT_ALGORITHM,
    )
    resp = client.post("/verify-slip", json={"token": token})
    assert resp.status_code == 400

def test_default_jwt_secret_is_not_the_public_hash():
    # The old default was SHA-256("test"), which anyone could use to forge slips.
    assert settings.JWT_SECRET_KEY != (
        "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
    )

def test_jwt_expiration_uses_configured_days():
    token = generate_clearance_slip_token("2025-00001", "DELA CRUZ, Juan M.", "BSIT", "fp")
    claims = decode_clearance_slip_token(token)
    assert claims["exp"] - claims["iat"] == settings.JWT_EXPIRATION_DAYS * 86400

def test_fingerprint_timestamp_normalises_aware_and_naive_values():
    from security.crypto import fingerprint_timestamp

    naive = datetime(2026, 3, 1, 8, 30, 15, 123456)
    aware_utc = naive.replace(tzinfo=timezone.utc)
    aware_manila = aware_utc.astimezone(timezone(timedelta(hours=8)))

    # SQLite returns naive rows, PostgreSQL returns aware ones, and a row
    # created inside the current transaction is aware: all must agree.
    assert fingerprint_timestamp(naive) == fingerprint_timestamp(aware_utc)
    assert fingerprint_timestamp(naive) == fingerprint_timestamp(aware_manila)
    assert fingerprint_timestamp(naive) == "2026-03-01T08:30:15.123456"
    assert fingerprint_timestamp(None) == ""

def test_fingerprint_is_identical_across_datetime_representations():
    naive = datetime(2026, 5, 4, 9, 0, 0, 500000)
    state_naive = [("OSA", "CLEARED", fingerprint_timestamp(naive))]
    state_aware = [
        ("OSA", "CLEARED", fingerprint_timestamp(naive.replace(tzinfo=timezone.utc)))
    ]

    assert compute_state_fingerprint(state_naive) == compute_state_fingerprint(state_aware)

def test_manifest_rejects_non_object_and_non_string_fields(tmp_path: Path, monkeypatch):
    _use_test_hmac_key(monkeypatch)
    payload = tmp_path / "data.csv"
    payload.write_text("StudentNo,Name\n", encoding="utf-8")
    manifest = tmp_path / "data.csv.manifest.json"

    manifest.write_text(json.dumps(["not", "an", "object"]), encoding="utf-8")
    with pytest.raises(SecurityError, match="not a JSON object"):
        verify_drop_file_manifest(payload, manifest)

    manifest.write_text(
        json.dumps(
            {
                "file": "data.csv",
                "source": "accounting",
                "sha256": hashlib.sha256(payload.read_bytes()).hexdigest(),
                "signature": ["not", "a", "string"],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(SecurityError, match="signature invalid"):
        verify_drop_file_manifest(payload, manifest)

    manifest.write_text(
        json.dumps(
            {
                "file": "data.csv",
                "source": "accounting",
                "sha256": 1234,
                "signature": "0" * 64,
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(SecurityError):
        verify_drop_file_manifest(payload, manifest)
