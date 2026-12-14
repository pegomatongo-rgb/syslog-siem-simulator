"""Runtime settings, read from environment variables or from Backend/.env (see .env.example)."""
import os
from pathlib import Path

from dotenv import load_dotenv

BACKEND_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BACKEND_DIR / ".env")


def _bool(name: str, default: bool) -> bool:
    value = os.getenv(name, "").strip().lower()
    return default if not value else value in {"1", "true", "yes", "on"}


def _int(name: str, default: int) -> int:
    value = os.getenv(name, "").strip()
    return int(value) if value else default


def _list(name: str) -> list[str]:
    return [item.strip() for item in os.getenv(name, "").split(",") if item.strip()]


# Syslog listener (UDP). 5140 avoids needing admin rights for the standard port 514.
SYSLOG_ENABLED = _bool("SYSLOG_ENABLED", True)
SYSLOG_HOST = os.getenv("SYSLOG_HOST", "0.0.0.0").strip()
SYSLOG_PORT = _int("SYSLOG_PORT", 5140)
# Only accept packets from these IPs / CIDR ranges (comma-separated). Empty means accept all.
SYSLOG_ALLOWED_SENDERS = _list("SYSLOG_ALLOWED_SENDERS")
QUEUE_MAX_SIZE = _int("QUEUE_MAX_SIZE", 10_000)

# Storage. Paths are absolute, so it doesn't matter which folder the server is started from.
DATABASE_PATH = Path(os.getenv("DATABASE_PATH") or BACKEND_DIR / "siem.db")
BLOCKLIST_DIR = Path(os.getenv("BLOCKLIST_DIR") or BACKEND_DIR / "data" / "blocklists")

# Threat intelligence. AbuseIPDB is optional: without a key only the local blocklists are used.
ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY", "").strip()
ABUSEIPDB_MIN_SCORE = _int("ABUSEIPDB_MIN_SCORE", 50)
ABUSEIPDB_CACHE_HOURS = _int("ABUSEIPDB_CACHE_HOURS", 24)

# Detection tuning.
BRUTE_FORCE_THRESHOLD = _int("BRUTE_FORCE_THRESHOLD", 5)
BRUTE_FORCE_WINDOW_MINUTES = _int("BRUTE_FORCE_WINDOW_MINUTES", 5)
