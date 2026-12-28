"""Knowledge-based identity challenge for public student inquiry.

A Student ID is an identifier, not a secret. The public inquiry endpoints
therefore require a second, private factor: the student's registered
institutional email address or their surname. Matching is exact (after
case-folding and trimming) so that a single character or an arbitrary
substring cannot satisfy the challenge.
"""
from core.models import Student


def identity_challenge_matches(student: Student, auth_factor: str | None) -> bool:
    if not auth_factor:
        return False

    factor = auth_factor.strip().lower()
    if not factor:
        return False

    email = (student.email or "").strip().lower()
    if email and factor == email:
        return True

    full_name = (student.full_name or "").strip().lower()
    if not full_name:
        return False
    if factor == full_name:
        return True

    # Names are stored as "LAST, First M."; the surname is the part before
    # the first comma.
    surname = full_name.split(",", 1)[0].strip()
    return bool(surname) and factor == surname
