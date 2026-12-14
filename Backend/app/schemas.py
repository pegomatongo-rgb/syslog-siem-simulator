"""API response models (what the dashboard receives)."""
from datetime import datetime

from pydantic import BaseModel, ConfigDict, computed_field

from app.parser import FACILITIES, SEVERITIES


class AlertOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    created_at: datetime
    severity: str
    alert_type: str
    description: str
    source_ip: str | None
    log_id: int | None


class LogOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    received_at: datetime
    event_time: datetime | None
    sender_ip: str | None
    parsed: bool
    syslog_format: str | None
    priority: int | None
    facility: int | None
    severity: int | None
    hostname: str | None
    service: str | None
    pid: int | None
    message: str | None
    raw: str
    source_ip: str | None
    dest_ip: str | None
    port: int | None
    username: str | None
    event_type: str | None
    threat_score: int | None
    threat_source: str | None
    threat_ip: str | None
    country: str | None
    is_malicious: bool

    @computed_field
    @property
    def severity_name(self) -> str | None:
        return SEVERITIES[self.severity] if self.severity is not None else None

    @computed_field
    @property
    def facility_name(self) -> str | None:
        return FACILITIES[self.facility] if self.facility is not None else None


class LogDetail(LogOut):
    alerts: list[AlertOut] = []


class SearchResult(BaseModel):
    query: str
    total: int
    limit: int
    offset: int
    items: list[LogOut]


class AlertList(BaseModel):
    total: int
    items: list[AlertOut]


class CountItem(BaseModel):
    name: str | None
    count: int


class SourceItem(BaseModel):
    ip: str
    count: int
    malicious: bool
    score: int | None


class TimelineBucket(BaseModel):
    start: datetime
    logs: int
    malicious: int
    alerts: int


class Stats(BaseModel):
    since: str
    bucket_seconds: int
    total_logs: int
    malicious_logs: int
    unique_sources: int
    total_alerts: int
    alerts_by_severity: dict[str, int]
    logs_by_severity: list[CountItem]
    suspicious_sources: list[SourceItem]  # failed logins, blocked connections or threat-intel matches
    top_services: list[CountItem]
    top_events: list[CountItem]
    timeline: list[TimelineBucket]
    pipeline: dict
