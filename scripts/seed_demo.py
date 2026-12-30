"""Generate signed demo drop bundles and run a mock Registrar API.

The payload schemas and manifest contract produced here match what
``importers/pipeline.py`` and ``security/crypto.py`` actually accept, so the
generated demo data can be ingested without hand-editing. Nothing in this
script is course material: it is the first-party demo generator the launcher
scripts and the test suite both use.

Run directly to write drop files and serve the mock API:
    python scripts/seed_demo.py
    python scripts/seed_demo.py --drops-only
"""
import argparse
from datetime import datetime, timezone
import hashlib
import hmac
import json
import sys
import uuid
from pathlib import Path

import uvicorn
from fastapi import FastAPI, Header, HTTPException, Response

# Ensure project root is in sys.path when executed as `python scripts/seed_demo.py`
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from core.config import settings


def _write_manifest(
    drop_dir: Path,
    filename: str,
    raw_bytes: bytes,
    source: str,
    record_count: int | None = None,
) -> dict:
    """Build the R14 manifest contract: file/source/sha256/nonce/issued_at + HMAC."""
    manifest_body = {
        "file": filename,
        "source": source,
        "sha256": hashlib.sha256(raw_bytes).hexdigest(),
        "nonce": uuid.uuid4().hex,
        "issued_at": datetime.now(timezone.utc).isoformat(),
    }
    if record_count is not None:
        manifest_body["record_count"] = record_count
    canonical = json.dumps(
        manifest_body, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    manifest_body["signature"] = hmac.new(
        settings.STARTER_HMAC_KEY.encode("utf-8"), canonical, hashlib.sha256
    ).hexdigest()
    (drop_dir / f"{filename}.manifest.json").write_text(
        json.dumps(manifest_body, indent=2) + "\n", encoding="utf-8"
    )
    return manifest_body


def write_signed_drop_file(
    drop_dir: Path,
    filename: str,
    content: str,
    source: str,
    tamper_hmac: bool = False,
    record_count: int | None = None,
) -> None:
    """Write a payload file and its companion HMAC-signed ``.manifest.json``."""
    file_path = drop_dir / filename
    raw_bytes = content.encode("utf-8")
    file_path.write_bytes(raw_bytes)

    manifest = _write_manifest(drop_dir, filename, raw_bytes, source, record_count)
    if tamper_hmac:
        # Deliberately corrupt the signature to trigger R14 quarantine.
        manifest["signature"] = "0000000000000000" + manifest["signature"][16:]
        (drop_dir / f"{filename}.manifest.json").write_text(
            json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
        )


def generate_drop_folder_bundles() -> None:
    drop_dir = Path(settings.DROP_FOLDER_PATH)
    drop_dir.mkdir(parents=True, exist_ok=True)

    # 1. Valid Library XML: 2 valid students, 1 ghost (Golden Record
    #    violation), 1 negative book count (validation trap).
    library_xml_content = """<?xml version="1.0" encoding="UTF-8"?>
<borrowers exported="2026-11-20" branch="DNSC Main Library">
  <borrower card="LIB-0001">
    <name>DELA CRUZ, Juan M.</name>
    <studentNo>2025-00001</studentNo>
    <program>BSIT</program>
    <yearLevel>3</yearLevel>
    <email>juan.delacruz@dnsc.edu.ph</email>
    <lastBorrowed>10/10/2026</lastBorrowed>
    <unreturnedBooks>0</unreturnedBooks>
    <unpaidFines>0.00</unpaidFines>
  </borrower>
  <borrower card="LIB-0002">
    <name>SANTOS, Maria L.</name>
    <studentNo>2025-00002</studentNo>
    <program>BSIS</program>
    <yearLevel>2</yearLevel>
    <email>maria.santos@dnsc.edu.ph</email>
    <lastBorrowed>10/12/2026</lastBorrowed>
    <unreturnedBooks>2</unreturnedBooks>
    <unpaidFines>150.00</unpaidFines>
  </borrower>
  <borrower card="LIB-0003">
    <name>GHOST, Student A.</name>
    <studentNo>2025-99999</studentNo>
    <program>BSIT</program>
    <yearLevel>1</yearLevel>
    <email>ghost@dnsc.edu.ph</email>
    <lastBorrowed>10/10/2026</lastBorrowed>
    <unreturnedBooks>0</unreturnedBooks>
    <unpaidFines>0.00</unpaidFines>
  </borrower>
  <borrower card="LIB-0004">
    <name>DELA CRUZ, Juan M.</name>
    <studentNo>2025-00001</studentNo>
    <program>BSIT</program>
    <yearLevel>3</yearLevel>
    <email>juan.delacruz@dnsc.edu.ph</email>
    <lastBorrowed>10/11/2026</lastBorrowed>
    <unreturnedBooks>-3</unreturnedBooks>
    <unpaidFines>0.00</unpaidFines>
  </borrower>
</borrowers>
"""
    write_signed_drop_file(
        drop_dir, "library_batch_01.xml", library_xml_content, "library", record_count=4
    )

    # 2. Tampered Library XML (R14 Security Quarantine Proof): valid schema,
    #    but the HMAC signature no longer matches the payload.
    tampered_xml_content = """<?xml version="1.0" encoding="UTF-8"?>
<borrowers exported="2026-11-20" branch="DNSC Main Library">
  <borrower card="LIB-0002">
    <name>SANTOS, Maria L.</name>
    <studentNo>2025-00002</studentNo>
    <program>BSIS</program>
    <yearLevel>2</yearLevel>
    <email>maria.santos@dnsc.edu.ph</email>
    <lastBorrowed>10/12/2026</lastBorrowed>
    <unreturnedBooks>0</unreturnedBooks>
    <unpaidFines>0.00</unpaidFines>
  </borrower>
</borrowers>
"""
    write_signed_drop_file(
        drop_dir,
        "library_tampered_02.xml",
        tampered_xml_content,
        "library",
        tamper_hmac=True,
        record_count=1,
    )

    # 3. Accounting CSV: 2 valid records, 1 ghost student, 1 non-numeric amount
    #    and 1 impossible date (validation traps).
    accounting_csv_content = (
        "StudentNo,Name,Term,Assessed,Paid,Balance,LastPaymentDate\n"
        "2025-00001,\"DELA CRUZ, Juan M.\",1S 2026-2027,\"9,200.00\",\"9,200.00\",0.00,2026-09-11\n"
        "2025-00002,\"SANTOS, Maria L.\",1S 2026-2027,\"9,200.00\",\"7,700.00\",\"1,500.00\",2026-10-27\n"
        "2025-99999,\"GHOST, Student A.\",1S 2026-2027,\"9,200.00\",0.00,\"9,200.00\",2026-11-01\n"
        "2025-00001,\"DELA CRUZ, Juan M.\",1S 2026-2027,\"9,200.00\",abc,x,2026-13-01\n"
    )
    write_signed_drop_file(
        drop_dir, "accounting_batch_01.csv", accounting_csv_content, "accounting", record_count=4
    )
    print(f"[SRE] Generated signed XML/CSV drop bundles in: {drop_dir.resolve()}")


# --- Mock Registrar Server with R5 Transient 503 Chaos Simulation ---
mock_registrar_app = FastAPI(title="DNSC Mock Registrar API (Source System)")
_REQUEST_COUNTER = {"count": 0}

_MASTERLIST = [
    {
        "student_id": "2025-00001",
        "last_name": "Dela Cruz",
        "first_name": "Juan",
        "middle_initial": "M.",
        "program_code": "IT",
        "program_name": "Bachelor of Science in Information Technology",
        "year_level": 3,
        "email": "juan.delacruz@dnsc.edu.ph",
        "status": "ENROLLED",
    },
    {
        "student_id": "2025-00002",
        "last_name": "Santos",
        "first_name": "Maria",
        "middle_initial": "L.",
        "program_code": "IS",
        "program_name": "Bachelor of Science in Information Systems",
        "year_level": 2,
        "email": "maria.santos@dnsc.edu.ph",
        "status": "ENROLLED",
    },
    {
        "student_id": "2025-00003",
        "last_name": "Lopez",
        "first_name": "Carlos",
        "middle_initial": "D.",
        "program_code": "BSIT",
        "program_name": "Bachelor of Science in Information Technology",
        "year_level": 2,
        "email": "carlos.lopez@dnsc.edu.ph",
        "status": "LOA",
    },
    {
        # R9 trap: malformed student ID.
        "student_id": "INVALID-ID-FORMAT",
        "last_name": "Ghost",
        "first_name": "Student",
        "middle_initial": None,
        "program_code": "BSIT",
        "program_name": "Bachelor of Science in Information Technology",
        "year_level": 2,
        "email": "ghost@dnsc.edu.ph",
        "status": "ENROLLED",
    },
    {
        # R9 trap: year level outside the permitted range.
        "student_id": "2025-00004",
        "last_name": "Reyes",
        "first_name": "Ana",
        "middle_initial": "P.",
        "program_code": "BSIT",
        "program_name": "Bachelor of Science in Information Technology",
        "year_level": 99,
        "email": "ana.reyes@dnsc.edu.ph",
        "status": "ENROLLED",
    },
]


def demo_masterlist() -> list[dict]:
    """The Registrar master list the mock API serves (also used by tests)."""
    return list(_MASTERLIST)


def _student_envelope(page: int = 1, size: int = 20) -> dict:
    start = (page - 1) * size
    items = _MASTERLIST[start:start + size]
    return {
        "page": page,
        "size": size,
        "total": len(_MASTERLIST),
        "has_next": start + size < len(_MASTERLIST),
        "data": items,
    }


@mock_registrar_app.get("/api/v1/students")
@mock_registrar_app.get("/api/v1/masterlist")
def get_registrar_masterlist(
    response: Response,
    page: int = 1,
    size: int = 20,
    x_api_key: str | None = Header(default=None),
):
    if x_api_key != settings.REGISTRAR_API_KEY:
        raise HTTPException(status_code=401, detail="Invalid Registrar API Key")

    _REQUEST_COUNTER["count"] += 1
    attempt = _REQUEST_COUNTER["count"]

    # R5: fail the first 2 attempts with 503 Service Unavailable to trigger
    # the client's retry/backoff path.
    if attempt % 3 != 0:
        response.status_code = 503
        return {
            "error": f"Simulated transient Registrar DB overload (Attempt {attempt}). Retry required."
        }

    if page < 1 or not 1 <= size <= 20:
        raise HTTPException(status_code=400, detail="page >= 1 and 1 <= size <= 20")
    return _student_envelope(page, size)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Write signed demo drop bundles and optionally serve the mock Registrar API."
    )
    parser.add_argument(
        "--drops-only",
        action="store_true",
        help="Write the signed drop bundles and exit without starting the API",
    )
    parser.add_argument("--port", type=int, default=8001, help="Mock Registrar API port")
    args = parser.parse_args()

    generate_drop_folder_bundles()
    print(f"[seed] Signed demo drop bundles written to {settings.DROP_FOLDER_PATH}")
    if args.drops_only:
        return

    print(
        f"[seed] Starting Mock Registrar API on http://127.0.0.1:{args.port} "
        "(simulating 503s on attempts 1 & 2)..."
    )
    uvicorn.run(mock_registrar_app, host="127.0.0.1", port=args.port)


if __name__ == "__main__":
    main()
