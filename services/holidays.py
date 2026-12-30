import logging
import time
from datetime import date, timedelta
import httpx
from core.config import settings

logger = logging.getLogger("zenith.holidays")

# Successful API results are cached indefinitely; a degraded fallback is
# cached only briefly so every request does not pay the 5-second upstream
# timeout while the API is down, yet a later call still retries the live API.
_HOLIDAY_CACHE: dict[int, set[date]] = {}
_FALLBACK_CACHE: dict[int, tuple[float, set[date]]] = {}
_FALLBACK_TTL_SECONDS = 60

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


def _easter_sunday(year: int) -> date:
    """Anonymous Gregorian computus for Easter Sunday (Holy Week anchor)."""
    a = year % 19
    b = year // 100
    c = year % 100
    d = b // 4
    e = b % 4
    f = (b + 8) // 25
    g = (b - f + 1) // 3
    h = (19 * a + b - d - g + 15) % 30
    i = c // 4
    k = c % 4
    l = (32 + 2 * e + 2 * i - h - k) % 7
    m = (a + 11 * h + 22 * l) // 451
    month = (h + l - 7 * m + 114) // 31
    day = ((h + l - 7 * m + 114) % 31) + 1
    return date(year, month, day)


def _holy_week(year: int) -> set[date]:
    """Maundy Thursday, Good Friday and Black Saturday (PH regular/special)."""
    easter = _easter_sunday(year)
    return {easter - timedelta(days=offset) for offset in (3, 2, 1)}


def _fallback_holidays(year: int) -> set[date]:
    holidays = {date(year, month, day) for month, day in _FALLBACK_PH_HOLIDAYS}
    holidays.add(_national_heroes_day(year))
    holidays.update(_holy_week(year))
    return holidays


async def get_ph_holidays(year: int) -> set[date]:
    if year in _HOLIDAY_CACHE:
        return _HOLIDAY_CACHE[year]

    now = time.monotonic()
    cached_fallback = _FALLBACK_CACHE.get(year)
    if cached_fallback and now - cached_fallback[0] < _FALLBACK_TTL_SECONDS:
        return cached_fallback[1]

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
        # Cache briefly so repeated inquiries do not each wait for the timeout.
        logger.warning(
            "Nager.Date unavailable for %s (%s); using the built-in PH holiday calendar.",
            year,
            exc,
        )
        fallback = _fallback_holidays(year)
        _FALLBACK_CACHE[year] = (now, fallback)
        return fallback

    _HOLIDAY_CACHE[year] = holidays
    _FALLBACK_CACHE.pop(year, None)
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
