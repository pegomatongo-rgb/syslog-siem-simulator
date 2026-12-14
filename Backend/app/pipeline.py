"""The ETL pipeline for one syslog message: parse -> enrich -> detect -> store."""
from datetime import datetime

from app.database import SessionLocal
from app.detection import DetectionEngine, classify_event
from app.enrichment import ThreatIntel
from app.models import Alert, Log
from app.parser import parse_syslog
from app.timeutils import utc_now

LOG_COLUMNS = frozenset(Log.__table__.columns.keys()) - {"id"}


class Pipeline:
    def __init__(self, session_factory=SessionLocal, intel: ThreatIntel | None = None,
                 detector: DetectionEngine | None = None):
        self.session_factory = session_factory
        self.intel = intel if intel is not None else ThreatIntel.from_config(session_factory)
        self.detector = detector if detector is not None else DetectionEngine.from_config()

    def process(self, raw: str, sender_ip: str | None = None,
                received_at: datetime | None = None) -> int:
        """Store one message (and any alerts it triggers). Returns the new log's id."""
        received_at = received_at or utc_now()
        record = parse_syslog(raw, now=received_at)
        record["sender_ip"] = sender_ip
        record["received_at"] = received_at
        record["event_type"] = classify_event(record.get("message") or "")
        self.intel.enrich(record)
        alerts = self.detector.process(record)

        with self.session_factory() as session:
            log = Log(**{key: value for key, value in record.items() if key in LOG_COLUMNS})
            session.add(log)
            session.flush()  # assigns log.id so the alerts can point at it
            for alert in alerts:
                session.add(Alert(log_id=log.id, created_at=received_at, **alert))
            session.commit()
            return log.id
