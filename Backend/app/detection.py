"""Detection rules (the correlation engine).

Each log is first classified into an event type (auth_failure, auth_success, ...). Rules then
look at events from the same source IP over sliding time windows. All state lives in memory
with hard size limits, so a flood of made-up IPs can't exhaust RAM, and each rule has a
cooldown so an ongoing attack produces one alert per window instead of one per log line.
"""
import threading
from collections import OrderedDict, deque
from datetime import datetime, timedelta

from app import config
from app.timeutils import utc_now

EVENT_PATTERNS = (
    ("auth_failure", (
        "failed password", "authentication failure", "authentication failed", "login failed",
        "failed login", "invalid user", "failed publickey", "login incorrect", "failed to log on",
    )),
    ("auth_success", (
        "accepted password", "accepted publickey", "accepted keyboard-interactive",
        "login successful", "successful login",
    )),
    ("connection_blocked", ("[ufw block]", "blocked", "action=drop", "action=deny")),
    ("http_request", (" http/1.", " http/2")),
)


def classify_event(message: str) -> str | None:
    text = message.lower()
    for event_type, needles in EVENT_PATTERNS:
        if any(needle in text for needle in needles):
            return event_type
    return None


class _SlidingWindow:
    """Recent (time, value) events per key. Keys are kept in least-recently-updated order,
    so stale keys are evicted from the front and the total number of keys is capped."""

    def __init__(self, window: timedelta, max_keys: int, max_events_per_key: int):
        self.window = window
        self.max_keys = max_keys
        self.max_events = max_events_per_key
        self._events: OrderedDict[str, deque] = OrderedDict()

    def add(self, key: str, now: datetime, value=None) -> deque:
        events = self._events.pop(key, None) or deque(maxlen=self.max_events)
        events.append((now, value))
        cutoff = now - self.window
        while events and events[0][0] <= cutoff:
            events.popleft()
        self._events[key] = events  # re-inserted at the end: most recently updated
        while self._events:
            oldest_key, oldest = next(iter(self._events.items()))
            if len(self._events) > self.max_keys or not oldest or oldest[-1][0] <= cutoff:
                del self._events[oldest_key]
            else:
                break
        return events

    def __len__(self) -> int:
        return len(self._events)


class _Expiring:
    """Remembers when something last happened per key, and forgets it after `ttl`."""

    def __init__(self, ttl: timedelta, max_keys: int):
        self.ttl = ttl
        self.max_keys = max_keys
        self._seen: OrderedDict[str, datetime] = OrderedDict()

    def get(self, key: str, now: datetime) -> datetime | None:
        seen = self._seen.get(key)
        return seen if seen is not None and now - seen < self.ttl else None

    def set(self, key: str, now: datetime) -> None:
        self._seen.pop(key, None)
        self._seen[key] = now
        while self._seen:
            oldest_key, seen = next(iter(self._seen.items()))
            if len(self._seen) > self.max_keys or now - seen >= self.ttl:
                del self._seen[oldest_key]
            else:
                break

    def __len__(self) -> int:
        return len(self._seen)


def _alert(severity: str, alert_type: str, description: str, source_ip: str | None) -> dict:
    return {"severity": severity, "alert_type": alert_type, "description": description,
            "source_ip": source_ip}


def _duration(delta: timedelta) -> str:
    minutes = round(delta.total_seconds() / 60)
    if minutes < 1:
        return "less than a minute"
    return "1 minute" if minutes == 1 else f"{minutes} minutes"


class DetectionEngine:
    def __init__(
        self,
        brute_force_threshold: int = 5,
        brute_force_window: timedelta = timedelta(minutes=5),
        spray_threshold: int = 4,
        spray_window: timedelta = timedelta(minutes=10),
        compromise_window: timedelta = timedelta(hours=1),
        intel_cooldown: timedelta = timedelta(hours=1),
        max_tracked_ips: int = 50_000,
    ):
        self.brute_force_threshold = brute_force_threshold
        self.brute_force_window = brute_force_window
        self.spray_threshold = spray_threshold
        self.spray_window = spray_window
        self._lock = threading.Lock()
        self._failures = _SlidingWindow(brute_force_window, max_tracked_ips, brute_force_threshold)
        self._attempted_users = _SlidingWindow(spray_window, max_tracked_ips, 200)
        self._brute_forced = _Expiring(compromise_window, max_tracked_ips)  # IP -> last brute-force alert
        self._sprayed = _Expiring(spray_window, max_tracked_ips)
        self._intel_reported = _Expiring(intel_cooldown, max_tracked_ips)

    @classmethod
    def from_config(cls) -> "DetectionEngine":
        return cls(
            brute_force_threshold=config.BRUTE_FORCE_THRESHOLD,
            brute_force_window=timedelta(minutes=config.BRUTE_FORCE_WINDOW_MINUTES),
        )

    def tracked_keys(self) -> int:
        """How many IPs the rules currently remember (useful to verify memory stays bounded)."""
        with self._lock:
            return sum(map(len, (self._failures, self._attempted_users, self._brute_forced,
                                 self._sprayed, self._intel_reported)))

    def process(self, log: dict) -> list[dict]:
        """Run every rule against one enriched log and return the alerts it raises."""
        now = log.get("received_at") or utc_now()
        ip = log.get("source_ip")
        user = log.get("username")
        event = log.get("event_type")
        alerts = []
        with self._lock:
            if event == "auth_failure" and ip:
                alerts += self._brute_force(ip, now)
                if user:
                    alerts += self._password_spray(ip, user, now)
            elif event == "auth_success" and ip:
                alerts += self._compromise(ip, user, now)
            if log.get("is_malicious") and log.get("threat_ip"):
                alerts += self._known_bad_ip(log, now)
        return alerts

    def _brute_force(self, ip: str, now: datetime) -> list[dict]:
        failures = len(self._failures.add(ip, now))
        last_alert = self._brute_forced.get(ip, now)
        if failures < self.brute_force_threshold:
            return []
        if last_alert is not None and now - last_alert < self.brute_force_window:
            return []  # already alerted for this attack window
        self._brute_forced.set(ip, now)
        return [_alert(
            "High", "Possible Brute Force",
            f"{self.brute_force_threshold} or more failed logins from {ip} within "
            f"{_duration(self.brute_force_window)}.",
            ip,
        )]

    def _password_spray(self, ip: str, user: str, now: datetime) -> list[dict]:
        users = {value for _, value in self._attempted_users.add(ip, now, user.lower())}
        if len(users) < self.spray_threshold or self._sprayed.get(ip, now) is not None:
            return []
        self._sprayed.set(ip, now)
        sample = ", ".join(sorted(users)[:5])
        return [_alert(
            "High", "Possible Password Spraying",
            f"{ip} tried {len(users)} different accounts within {_duration(self.spray_window)} "
            f"({sample}).",
            ip,
        )]

    def _compromise(self, ip: str, user: str | None, now: datetime) -> list[dict]:
        attack_time = self._brute_forced.get(ip, now)
        if attack_time is None:
            return []
        who = f" as {user}" if user else ""
        return [_alert(
            "Critical", "Possible Account Compromise",
            f"Successful login{who} from {ip}, {_duration(now - attack_time)} after a "
            "brute-force alert for the same IP.",
            ip,
        )]

    def _known_bad_ip(self, log: dict, now: datetime) -> list[dict]:
        bad_ip = log["threat_ip"]
        if self._intel_reported.get(bad_ip, now) is not None:
            return []
        self._intel_reported.set(bad_ip, now)
        return [_alert(
            "High", "Known Malicious IP",
            f"{bad_ip} is flagged by {log.get('threat_source')} "
            f"(threat score {log.get('threat_score')}/100).",
            bad_ip,
        )]
