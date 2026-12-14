"""Test setup: a throwaway database and blocklist folder, configured before the app is imported."""
import os
import shutil
import tempfile
from pathlib import Path

import pytest

TMP_DIR = Path(tempfile.mkdtemp(prefix="siem-tests-"))
BLOCKLIST_DIR = TMP_DIR / "blocklists"
BLOCKLIST_DIR.mkdir()
(BLOCKLIST_DIR / "local.txt").write_text("203.0.113.0/25\n198.51.100.23  # known bad\n", encoding="utf-8")
os.environ.update({
    "DATABASE_PATH": str(TMP_DIR / "test.db"),
    "BLOCKLIST_DIR": str(BLOCKLIST_DIR),
    "SYSLOG_ENABLED": "false",
    "ABUSEIPDB_API_KEY": "",  # never call the real API from tests, even if Backend/.env has a key
})

from app.database import SessionLocal, engine, init_db  # noqa: E402
from app.detection import DetectionEngine  # noqa: E402
from app.enrichment import ThreatIntel  # noqa: E402
from app.models import Alert, IPReputation, Log  # noqa: E402
from app.pipeline import Pipeline  # noqa: E402

init_db()


@pytest.fixture(scope="session", autouse=True)
def _cleanup():
    yield
    engine.dispose()
    shutil.rmtree(TMP_DIR, ignore_errors=True)


@pytest.fixture
def db():
    """An empty database for each test (returns the session factory)."""
    with SessionLocal() as session:
        session.query(Alert).delete()
        session.query(Log).delete()
        session.query(IPReputation).delete()
        session.commit()
    return SessionLocal


@pytest.fixture
def pipeline(db):
    return Pipeline(session_factory=db, intel=ThreatIntel(BLOCKLIST_DIR), detector=DetectionEngine())
