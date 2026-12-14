"""Turn raw syslog lines (RFC 3164 "BSD" and RFC 5424) into structured fields."""
import re
from datetime import datetime, timedelta, timezone

from app.extractor import extract_iocs
from app.timeutils import utc_now

FACILITIES = (
    "kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron",
    "authpriv", "ftp", "ntp", "security", "console", "solaris-cron",
    "local0", "local1", "local2", "local3", "local4", "local5", "local6", "local7",
)
SEVERITIES = ("emerg", "alert", "crit", "err", "warning", "notice", "info", "debug")
# RFC 3164 section 4.3.3: a message that arrives without <PRI> is treated as user.notice (1*8 + 5).
DEFAULT_PRIORITY = 13
MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")

PRI_RE = re.compile(r"<(?P<pri>\d{1,3})>")
RFC5424_RE = re.compile(
    r"(?P<version>[1-9]\d?) (?P<timestamp>\S+) (?P<hostname>\S+) (?P<app>\S+) (?P<procid>\S+) "
    r"(?P<msgid>\S+) (?P<sd>-|(?:\[(?:[^\]\"\\]|\\.|\"(?:[^\"\\]|\\.)*\")*\])+)(?: (?P<msg>.*))?",
    re.DOTALL,
)
_TAG = r"(?P<tag>[^\s:\[\]]+)(?:\[(?P<pid>\d{1,10})\])?: ?(?P<msg>.*)"
_BSD_STAMP = r"(?P<month>" + "|".join(MONTHS) + r") +(?P<day>\d{1,2}) (?P<clock>\d\d:\d\d:\d\d) "
_ISO_STAMP = r"(?P<iso>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\S*) "  # rsyslog "high precision" format
RFC3164_FORMATS = (
    re.compile(_BSD_STAMP + r"(?P<hostname>\S+) " + _TAG, re.DOTALL),
    re.compile(_ISO_STAMP + r"(?P<hostname>\S+) " + _TAG, re.DOTALL),
    re.compile(_BSD_STAMP + r"(?P<hostname>\S+) (?P<msg>.*)", re.DOTALL),  # no program tag
)


def _bsd_time(month: str, day: str, clock: str, now: datetime) -> datetime | None:
    """RFC 3164 timestamps have no year or time zone: assume the server's zone and the latest
    year that doesn't put the event in the future (so 'Dec 31' received on Jan 1 is last year)."""
    local_now = now.astimezone()
    hour, minute, second = (int(part) for part in clock.split(":"))
    for year in (local_now.year, local_now.year - 1):
        try:
            stamp = datetime(year, MONTHS.index(month) + 1, int(day), hour, minute, second,
                             tzinfo=local_now.tzinfo)
        except ValueError:  # e.g. Feb 29 outside a leap year, or 25:00:00
            continue
        if stamp - local_now <= timedelta(days=1):
            return stamp.astimezone(timezone.utc)
    return None


def _iso_time(value: str) -> datetime | None:
    if value == "-":
        return None
    try:
        stamp = datetime.fromisoformat(value)
    except ValueError:
        return None
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=timezone.utc)
    return stamp.astimezone(timezone.utc)


def _nil(value: str | None) -> str | None:
    return None if value in (None, "", "-") else value


def _rfc5424_fields(match: re.Match) -> dict:
    message = match.group("msg")
    if message and message.startswith("\ufeff"):  # optional UTF-8 BOM before MSG
        message = message[1:]
    procid = _nil(match.group("procid"))
    return {
        "syslog_format": "rfc5424",
        "event_time": _iso_time(match.group("timestamp")),
        "hostname": _nil(match.group("hostname")),
        "service": _nil(match.group("app")),
        "pid": int(procid) if procid and procid.isdecimal() and len(procid) <= 10 else None,
        "message": message,
    }


def _rfc3164_fields(match: re.Match, now: datetime) -> dict:
    parts = match.groupdict()
    if parts.get("iso"):
        event_time = _iso_time(parts["iso"])
    else:
        event_time = _bsd_time(parts["month"], parts["day"], parts["clock"], now)
    return {
        "syslog_format": "rfc3164",
        "event_time": event_time,
        "hostname": parts["hostname"],
        "service": parts.get("tag"),
        "pid": int(parts["pid"]) if parts.get("pid") else None,
        "message": parts["msg"],
    }


def parse_syslog(raw: str, now: datetime | None = None) -> dict:
    """Parse one syslog line. Lines that match no known format are still returned
    (parsed=False, message=the whole line) so nothing is ever thrown away."""
    now = now or utc_now()
    line = raw.replace("\x00", "").rstrip("\r\n")
    record = {
        "raw": line, "parsed": False, "syslog_format": None,
        "priority": None, "facility": None, "severity": None, "event_time": None,
        "hostname": None, "service": None, "pid": None, "message": line,
    }

    priority = None
    body = line
    pri_match = PRI_RE.match(line)
    if pri_match and int(pri_match.group("pri")) <= 191:  # facility 0-23 * 8 + severity 0-7
        priority = int(pri_match.group("pri"))
        body = line[pri_match.end():]

    fields = None
    if priority is not None and (match := RFC5424_RE.fullmatch(body)):
        fields = _rfc5424_fields(match)
    else:
        for pattern in RFC3164_FORMATS:
            if match := pattern.fullmatch(body):
                fields = _rfc3164_fields(match, now)
                break

    if fields is not None:
        record.update(fields, parsed=True)
        priority = DEFAULT_PRIORITY if priority is None else priority
    elif priority is not None:
        record["message"] = body  # unknown format, but the <PRI> was valid

    if priority is not None:
        record.update(priority=priority, facility=priority >> 3, severity=priority & 7)
    record.update(extract_iocs(record["message"] or ""))
    return record
