import logging
from datetime import date, timedelta
import httpx
from core.config import settings

logger = logging.getLogger("zenith.holidays")

# Only successful API results are cached. A fallback result is deliberately
# left uncached so a later call retries the live API instead of being pinned
# to the degraded calendar for the lifetime of the process.
_HOLIDAY_CACHE: dict[int, set[date]] = {}

# Fallback Philippine Regular Holidays if offline during live defense.
# NOTE: movable Islamic holidays (Eid al-Fitr / Eid al-Adha) are proclaimed
# per year and are not representable in a fixed table; the live API is the
# authoritative source for those.
_FALLBACK_PH_HOLIDAYS = [
    (1, 1),   # New Year's Day
    (4, 9),   # Araw ng Kagitingan
    (5, 1),   # Labor Day
    (6, 12),  # Independence Day
    (8, 21),  # Ninoy Aquino Day
    (11, 1),  # All Saints' Day
    (11, 30), # Bonifacio Day
    (12, 8),  # Feast of the Immaculate Conception
    (12, 24), # Christmas Eve (special non-working)
    (12, 25), # Christmas Day
    (12, 30), # Rizal Day
    (12, 31), # Last Day of the Year (special non-working)
]


def _national_heroes_day(year: int) -> date:
    """National Heroes Day is the last Monday of August, not a fixed date."""
    d = date(year, 8, 31)
    while d.weekday() != 0:  # Monday == 0
        d -= timedelta(days=1)
    return d


def _fallback_holidays(year: int) -> set[date]:
    holidays = {date(year, month, day) for month, day in _FALLBACK_PH_HOLIDAYS}
    holidays.add(_national_heroes_day(year))
    return holidays


async def get_ph_holidays(year: int) -> set[date]:
    if year in _HOLIDAY_CACHE:
        return _HOLIDAY_CACHE[year]

    url = f"{settings.NAGER_DATE_BASE_URL}/{year}/PH"
    holidays: set[date] = set()
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.get(url)
            resp.raise_for_status()
            for item in resp.json():
                holidays.add(date.fromisoformat(item["date"]))
    except Exception as exc:
        # Fall back to the built-in calendar, but say so: an SLA deadline
        # computed from a degraded calendar should be visible in the logs.
        # Do not cache the fallback; retry the live API next time.
        logger.warning(
            "Nager.Date unavailable for %s (%s); using the built-in PH holiday calendar.",
            year,
            exc,
        )
        return _fallback_holidays(year)

    _HOLIDAY_CACHE[year] = holidays
    return holidays


async def calculate_clearance_deadline(start_date: date, business_days: int = 10) -> date:
    current = start_date
    days_added = 0
    holidays = await get_ph_holidays(current.year)
    fetched_years = {current.year}

    while days_added < business_days:
        current += timedelta(days=1)
        if current.year not in fetched_years:
            holidays = holidays | (await get_ph_holidays(current.year))
            fetched_years.add(current.year)
        if current.weekday() < 5 and current not in holidays:
            days_added += 1

    return current


async def business_days_remaining(deadline: date, start_date: date | None = None) -> int:
    """Whole business days left from ``start_date`` (default: today) to ``deadline``."""
    start = start_date or date.today()
    if deadline <= start:
        return 0

    holidays = await get_ph_holidays(start.year)
    if deadline.year != start.year:
        holidays = holidays | (await get_ph_holidays(deadline.year))

    count = 0
    current = start
    while current < deadline:
        current += timedelta(days=1)
        if current.weekday() < 5 and current not in holidays:
            count += 1
    return count
