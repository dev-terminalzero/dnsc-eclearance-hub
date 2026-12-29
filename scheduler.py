import argparse
import asyncio
import logging
import signal
import time
from sqlalchemy import select
from core.database import SessionLocal, Base, engine
from core.models import ClearanceRecord, OfficeType, ClearanceStatus
from importers.pipeline import fetch_all_registrar_students, process_registrar_records, scan_drop_folder
from security.crypto import mask_student_id

logger = logging.getLogger("zenith.scheduler")


async def run_scheduled_cycle(poll_registrar: bool = True) -> dict:
    Base.metadata.create_all(bind=engine)
    with SessionLocal() as db:
        reg_stats = {"skipped": 1}
        if poll_registrar:
            try:
                raw_students = await fetch_all_registrar_students()
                reg_stats = process_registrar_records(db, raw_students)
            except Exception as exc:
                logger.error("Registrar poll failed: %s", exc)
                reg_stats = {"error": "Registrar poll failed; see logs."}

        try:
            drop_stats = scan_drop_folder(db)
        except Exception as exc:
            logger.error("Drop-folder scan failed: %s", exc)
            drop_stats = {"error": "Drop-folder scan failed; see logs."}

        print("\n=== DNSC e-CLEARANCE HUB: SCHEDULED HOLD SUMMARY (R2) ===")
        hold_summary = {}
        for off in OfficeType:
            holds = db.scalars(
                select(ClearanceRecord).where(
                    ClearanceRecord.office == off,
                    ClearanceRecord.status == ClearanceStatus.HOLD,
                )
            ).all()
            hold_summary[off.value] = len(holds)
            print(f"[{off.value}] Active Holds: {len(holds)}")
            for h in holds[:3]:
                print(f"   -> Student {mask_student_id(h.student_id)}: {h.remarks}")

        return {"registrar": reg_stats, "drop_folder": drop_stats, "hold_summary": hold_summary}


def main():
    parser = argparse.ArgumentParser(description="DNSC e-Clearance Scheduled Ingestion & HOLD Summary")
    parser.add_argument("--once", action="store_true", help="Run a single ingestion cycle and exit")
    parser.add_argument("--interval", type=int, default=300, help="Polling interval in seconds")
    parser.add_argument("--no-registrar", action="store_true", help="Skip Registrar API poll")
    args = parser.parse_args()

    if args.interval <= 0:
        parser.error("--interval must be a positive number of seconds")

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )

    if args.once:
        asyncio.run(run_scheduled_cycle(poll_registrar=not args.no_registrar))
        return

    stopping = {"requested": False}

    def _request_stop(signum, _frame) -> None:
        logger.info("Received signal %s; finishing the current cycle and exiting.", signum)
        stopping["requested"] = True

    signal.signal(signal.SIGINT, _request_stop)
    signal.signal(signal.SIGTERM, _request_stop)

    logger.info("Starting scheduled ingestion daemon (every %ss).", args.interval)
    while not stopping["requested"]:
        try:
            stats = asyncio.run(run_scheduled_cycle(poll_registrar=not args.no_registrar))
            logger.info(
                "Cycle finished: registrar=%s drop_folder=%s",
                stats["registrar"],
                stats["drop_folder"],
            )
        except Exception as exc:
            # One bad cycle must not kill the daemon.
            logger.exception("Scheduled cycle failed: %s", exc)

        # Sleep in short slices so SIGINT/SIGTERM is honoured promptly.
        deadline = time.monotonic() + args.interval
        while not stopping["requested"] and time.monotonic() < deadline:
            time.sleep(min(1.0, max(0.0, deadline - time.monotonic())))

    logger.info("Scheduler stopped cleanly.")


if __name__ == "__main__":
    main()
