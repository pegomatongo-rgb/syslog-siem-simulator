"""Time helpers shared by the parser, the detection rules and the API."""
import re
from datetime import datetime, timedelta, timezone

_DURATION_RE = re.compile(r"(\d{1,5})([mhd])")
_UNITS = {"m": "minutes", "h": "hours", "d": "days"}


def utc_now() -> datetime:
    """Current time as a timezone-aware UTC datetime (datetime.utcnow() is deprecated)."""
    return datetime.now(timezone.utc)


def parse_duration(value: str) -> timedelta | None:
    """'15m', '24h', '7d' -> timedelta. 'all' or '' -> None, meaning no time limit."""
    value = (value or "").strip().lower()
    if value in ("", "all"):
        return None
    match = _DURATION_RE.fullmatch(value)
    if not match:
        raise ValueError(
            f"Invalid time range {value!r}: use a number followed by m, h or d (15m, 24h, 7d) or 'all'."
        )
    return timedelta(**{_UNITS[match.group(2)]: int(match.group(1))})
