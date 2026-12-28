"""CLI tool for managing DNSC e-Clearance Hub staff accounts.

Usage:
    python scripts/manage_staff.py list
    python scripts/manage_staff.py create <username> <office> <password> [--admin]
    python scripts/manage_staff.py reset-password <username> <new_password>
    python scripts/manage_staff.py delete <username>
"""
import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sqlalchemy import select  # noqa: E402

from core.database import SessionLocal  # noqa: E402
from core.models import OfficeType, StaffSession, StaffUser  # noqa: E402
from security.crypto import hash_password  # noqa: E402


def cmd_list(_args: argparse.Namespace) -> int:
    with SessionLocal() as db:
        users = db.scalars(select(StaffUser).order_by(StaffUser.username)).all()
        if not users:
            print("No staff accounts found.")
            return 0
        for u in users:
            role = "ADMIN" if u.is_admin else "STAFF"
            print(f"{u.username:<20} {u.office.value:<12} {role}")
    return 0


def cmd_create(args: argparse.Namespace) -> int:
    office = OfficeType(args.office.upper())
    with SessionLocal() as db:
        if db.scalar(select(StaffUser).where(StaffUser.username == args.username)):
            print(f"Error: user '{args.username}' already exists.", file=sys.stderr)
            return 1
        user = StaffUser(
            username=args.username,
            password_hash=hash_password(args.password),
            office=office,
            is_admin=args.admin,
        )
        db.add(user)
        db.commit()
        print(f"Created staff account '{args.username}' ({office.value}).")
    return 0


def cmd_reset_password(args: argparse.Namespace) -> int:
    with SessionLocal() as db:
        user = db.scalar(select(StaffUser).where(StaffUser.username == args.username))
        if not user:
            print(f"Error: user '{args.username}' not found.", file=sys.stderr)
            return 1
        user.password_hash = hash_password(args.password)
        sessions = db.scalars(
            select(StaffSession).where(StaffSession.username == args.username)
        ).all()
        for sess in sessions:
            db.delete(sess)
        db.commit()
        print(
            f"Password updated for '{args.username}' "
            f"(revoked {len(sessions)} active session(s))."
        )
    return 0


def cmd_delete(args: argparse.Namespace) -> int:
    with SessionLocal() as db:
        user = db.scalar(select(StaffUser).where(StaffUser.username == args.username))
        if not user:
            print(f"Error: user '{args.username}' not found.", file=sys.stderr)
            return 1
        db.delete(user)
        db.commit()
        print(f"Deleted staff account '{args.username}'.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Manage DNSC e-Clearance Hub staff accounts.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_list = sub.add_parser("list", help="List all staff accounts")
    p_list.set_defaults(func=cmd_list)

    p_create = sub.add_parser("create", help="Create a new staff account")
    p_create.add_argument("username")
    p_create.add_argument("office", choices=[o.value for o in OfficeType])
    p_create.add_argument("password")
    p_create.add_argument("--admin", action="store_true")
    p_create.set_defaults(func=cmd_create)

    p_reset = sub.add_parser("reset-password", help="Rotate a staff account password")
    p_reset.add_argument("username")
    p_reset.add_argument("password")
    p_reset.set_defaults(func=cmd_reset_password)

    p_delete = sub.add_parser("delete", help="Delete a staff account")
    p_delete.add_argument("username")
    p_delete.set_defaults(func=cmd_delete)

    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
