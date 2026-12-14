"""Threat intelligence: local blocklist feeds plus optional, cached AbuseIPDB lookups."""
import ipaddress
import logging
import re
import time
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path

import requests

from app import config
from app.models import IPReputation
from app.timeutils import utc_now

logger = logging.getLogger(__name__)
ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"


@dataclass(frozen=True)
class Reputation:
    ip: str
    score: int  # 0-100
    source: str  # "blocklist:<feed>" or "abuseipdb"
    country: str | None = None
    malicious: bool = False


class Blocklist:
    """IPs and CIDR ranges from every *.txt file in a folder; the file name is the feed name.
    Files are re-read automatically when they change (checked at most every 30 seconds)."""

    RECHECK_SECONDS = 30

    def __init__(self, folder: Path):
        self.folder = Path(folder)
        self._exact: dict = {}  # ip_address -> feed
        self._networks: list = []  # (ip_network, feed)
        self._signature = None
        self._next_check = 0.0
        self.reload()

    def _files(self) -> list[Path]:
        return sorted(self.folder.glob("*.txt")) if self.folder.is_dir() else []

    def _current_signature(self) -> tuple:
        return tuple((path.name, path.stat().st_mtime_ns, path.stat().st_size) for path in self._files())

    def reload(self) -> None:
        exact, networks = {}, []
        for path in self._files():
            for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
                entry = re.split(r"[#;]", line, maxsplit=1)[0].strip()  # '#' and ';' start comments
                if not entry:
                    continue
                try:
                    network = ipaddress.ip_network(entry.split()[0], strict=False)
                except ValueError:
                    continue
                if network.num_addresses == 1:
                    exact.setdefault(network.network_address, path.stem)
                else:
                    networks.append((network, path.stem))
        self._exact, self._networks = exact, networks
        self._signature = self._current_signature()
        logger.info("Loaded %d blocklist entries from %s", len(self), self.folder)

    def reload_if_changed(self) -> None:
        if time.monotonic() < self._next_check:
            return
        self._next_check = time.monotonic() + self.RECHECK_SECONDS
        if self._current_signature() != self._signature:
            self.reload()

    def match(self, ip) -> str | None:
        """The feed that lists this ip_address object, or None."""
        feed = self._exact.get(ip)
        if feed:
            return feed
        for network, feed in self._networks:
            if ip.version == network.version and ip in network:
                return feed
        return None

    def __len__(self) -> int:
        return len(self._exact) + len(self._networks)


class ThreatIntel:
    def __init__(self, blocklist_dir, api_key: str = "", min_score: int = 50, cache_hours: int = 24,
                 session_factory=None):
        self.blocklist = Blocklist(blocklist_dir)
        self.api_key = api_key
        self.min_score = min_score
        self.cache_ttl = timedelta(hours=cache_hours)
        self.session_factory = session_factory
        self._http = requests.Session()
        self._paused_until = None

    @classmethod
    def from_config(cls, session_factory) -> "ThreatIntel":
        return cls(config.BLOCKLIST_DIR, config.ABUSEIPDB_API_KEY, config.ABUSEIPDB_MIN_SCORE,
                   config.ABUSEIPDB_CACHE_HOURS, session_factory)

    def lookup(self, ip_text: str) -> Reputation | None:
        try:
            ip = ipaddress.ip_address(ip_text)
        except ValueError:
            return None
        self.blocklist.reload_if_changed()
        feed = self.blocklist.match(ip)
        if feed:
            return Reputation(str(ip), 100, f"blocklist:{feed}", malicious=True)
        # Private / reserved addresses are never sent to AbuseIPDB: no answer, and it wastes quota.
        if self.api_key and self.session_factory and ip.is_global:
            return self._abuseipdb(str(ip))
        return None

    def enrich(self, record: dict) -> dict:
        """Add threat fields to a parsed log, based on the worse of its source / destination IP."""
        best = None
        for ip in (record.get("source_ip"), record.get("dest_ip")):
            reputation = self.lookup(ip) if ip else None
            if reputation and (best is None or
                               (reputation.malicious, reputation.score) > (best.malicious, best.score)):
                best = reputation
        record["is_malicious"] = bool(best and best.malicious)
        if best:
            record.update(threat_score=best.score, threat_source=best.source, threat_ip=best.ip,
                          country=best.country)
        return record

    def _pause(self, duration: timedelta) -> None:
        self._paused_until = utc_now() + duration

    def _abuseipdb(self, ip: str) -> Reputation | None:
        cached = self._cache_get(ip)
        if cached is not None:
            return cached
        if self._paused_until is not None and utc_now() < self._paused_until:
            return None
        try:
            response = self._http.get(
                ABUSEIPDB_URL,
                params={"ipAddress": ip, "maxAgeInDays": 90},
                headers={"Key": self.api_key, "Accept": "application/json"},
                timeout=5,
            )
        except requests.RequestException as exc:
            logger.warning("AbuseIPDB lookup for %s failed: %s", ip, type(exc).__name__)
            self._pause(timedelta(minutes=1))
            return None
        if response.status_code == 429:
            logger.warning("AbuseIPDB rate limit reached; pausing lookups for 1 hour")
            self._pause(timedelta(hours=1))
            return None
        if response.status_code in (401, 403):
            logger.error("AbuseIPDB rejected the API key (HTTP %s); check ABUSEIPDB_API_KEY in .env",
                         response.status_code)
            self._pause(timedelta(hours=1))
            return None
        if not response.ok:
            logger.warning("AbuseIPDB returned HTTP %s for %s", response.status_code, ip)
            self._pause(timedelta(minutes=5))
            return None
        try:
            data = response.json()["data"]
            score = int(data["abuseConfidenceScore"])
        except (ValueError, KeyError, TypeError):
            logger.warning("Unexpected AbuseIPDB response for %s", ip)
            return None
        reputation = Reputation(ip, score, "abuseipdb", data.get("countryCode"),
                                malicious=score >= self.min_score)
        self._cache_put(reputation, data.get("totalReports"))
        return reputation

    def _cache_get(self, ip: str) -> Reputation | None:
        with self.session_factory() as session:
            row = session.get(IPReputation, ip)
            if row is None or utc_now() - row.checked_at > self.cache_ttl:
                return None
            return Reputation(ip, row.score, "abuseipdb", row.country,
                              malicious=row.score >= self.min_score)

    def _cache_put(self, reputation: Reputation, total_reports) -> None:
        with self.session_factory() as session:
            session.merge(IPReputation(ip=reputation.ip, score=reputation.score,
                                       country=reputation.country, total_reports=total_reports,
                                       checked_at=utc_now()))
            session.commit()
