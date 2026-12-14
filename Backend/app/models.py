"""Database tables."""
from sqlalchemy import Boolean, Column, ForeignKey, Integer, String, Text
from sqlalchemy.orm import relationship

from app.database import Base, UTCDateTime
from app.timeutils import utc_now


class Log(Base):
    """One received syslog message, with everything the pipeline learned about it."""

    __tablename__ = "logs"

    id = Column(Integer, primary_key=True)
    received_at = Column(UTCDateTime, default=utc_now, nullable=False, index=True)
    sender_ip = Column(String, index=True)  # the device that sent the UDP packet
    raw = Column(Text, nullable=False)  # the original line, always kept

    # Parsed from the syslog header
    parsed = Column(Boolean, nullable=False, default=False)
    syslog_format = Column(String)  # "rfc3164", "rfc5424" or NULL
    priority = Column(Integer)
    facility = Column(Integer)
    severity = Column(Integer, index=True)
    event_time = Column(UTCDateTime)  # the timestamp written in the log line itself
    hostname = Column(String, index=True)
    service = Column(String, index=True)
    pid = Column(Integer)
    message = Column(Text)

    # Extracted from the message text
    source_ip = Column(String, index=True)
    dest_ip = Column(String, index=True)
    port = Column(Integer)
    username = Column(String, index=True)
    event_type = Column(String, index=True)  # auth_failure, auth_success, connection_blocked, ...

    # Threat-intel enrichment
    threat_score = Column(Integer)  # 0-100
    threat_source = Column(String)  # "blocklist:<feed>" or "abuseipdb"
    threat_ip = Column(String)  # which IP in the message matched
    country = Column(String)
    is_malicious = Column(Boolean, nullable=False, default=False, index=True)

    alerts = relationship("Alert", back_populates="log")


class Alert(Base):
    """Raised by a detection rule; linked to the log that triggered it."""

    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True)
    created_at = Column(UTCDateTime, default=utc_now, nullable=False, index=True)
    severity = Column(String, nullable=False, index=True)  # Low / Medium / High / Critical
    alert_type = Column(String, nullable=False, index=True)
    description = Column(Text, nullable=False)
    source_ip = Column(String, index=True)
    log_id = Column(Integer, ForeignKey("logs.id", ondelete="SET NULL"), index=True)

    log = relationship("Log", back_populates="alerts")


class IPReputation(Base):
    """AbuseIPDB answers, cached so each IP is looked up at most once per cache period."""

    __tablename__ = "ip_reputation"

    ip = Column(String, primary_key=True)
    score = Column(Integer, nullable=False)
    country = Column(String)
    total_reports = Column(Integer)
    checked_at = Column(UTCDateTime, nullable=False, default=utc_now)
