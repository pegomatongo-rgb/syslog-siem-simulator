"""REST API used by the dashboard. Interactive documentation: http://127.0.0.1:8000/docs"""
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import Integer, cast, func, or_, select, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session, selectinload

from app.database import SessionLocal
from app.models import Alert, Log
from app.parser import SEVERITIES
from app.schemas import AlertList, LogDetail, SearchResult, Stats
from app.search import FIELD_HELP, QueryError, compile_query
from app.timeutils import parse_duration, utc_now

router = APIRouter(prefix="/api")
ALERT_SEVERITIES = ("Low", "Medium", "High", "Critical")
SUSPICIOUS_EVENTS = ("auth_failure", "connection_blocked")
# Chart bucket sizes (seconds); the smallest one giving at most 60 bars is used.
BUCKET_SIZES = (60, 120, 300, 600, 900, 1800, 3600, 7200, 10800, 21600, 43200, 86400, 172800, 604800)
SEARCH_EXAMPLES = [
    "failed password",
    "event:auth_failure AND NOT user:root",
    "malicious:true",
    "src:203.0.113.0/24",
    "service:sshd AND severity:<=4",
    "host:fw* AND port:[1 TO 1024]",
]


def get_db():
    with SessionLocal() as session:
        yield session


def _cutoff(since: str) -> datetime | None:
    try:
        window = parse_duration(since)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return utc_now() - window if window else None


def _listener_status(request: Request) -> dict:
    listener = getattr(request.app.state, "listener", None)
    return listener.snapshot() if listener else {"running": False}


@router.get("/health")
def health(request: Request):
    return {"status": "ok", "syslog": _listener_status(request)}


@router.get("/fields")
def fields():
    """Searchable fields and example queries, for the dashboard's help panel."""
    return {"fields": FIELD_HELP, "examples": SEARCH_EXAMPLES}


@router.get("/logs", response_model=SearchResult)
def search_logs(
    q: str = "",
    since: str = "24h",
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0, le=100_000),
    db: Session = Depends(get_db),
):
    """Search logs, newest first. `q` uses the query language described in app/search.py."""
    try:
        where, params = compile_query(q)
    except QueryError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    statement = select(Log).where(text(where).bindparams(**params))
    cutoff = _cutoff(since)
    if cutoff:
        statement = statement.where(Log.received_at >= cutoff)
    try:
        total = db.scalar(select(func.count()).select_from(statement.subquery()))
        items = db.scalars(
            statement.order_by(Log.received_at.desc(), Log.id.desc()).limit(limit).offset(offset)
        ).all()
    except OperationalError as exc:
        raise HTTPException(status_code=400, detail="The search engine couldn't run that query.") from exc
    return SearchResult(query=q, total=total, limit=limit, offset=offset, items=items)


@router.get("/logs/{log_id}", response_model=LogDetail)
def get_log(log_id: int, db: Session = Depends(get_db)):
    log = db.scalar(select(Log).options(selectinload(Log.alerts)).where(Log.id == log_id))
    if log is None:
        raise HTTPException(status_code=404, detail="Log not found")
    return log


@router.get("/alerts", response_model=AlertList)
def list_alerts(
    since: str = "24h",
    severity: str = "",
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0, le=100_000),
    db: Session = Depends(get_db),
):
    """Alerts, newest first. `severity` takes a comma-separated list, e.g. High,Critical."""
    statement = select(Alert)
    cutoff = _cutoff(since)
    if cutoff:
        statement = statement.where(Alert.created_at >= cutoff)
    wanted = [part.strip().capitalize() for part in severity.split(",") if part.strip()]
    if unknown := sorted(set(wanted) - set(ALERT_SEVERITIES)):
        raise HTTPException(status_code=400,
                            detail=f"Unknown severity {', '.join(unknown)}. Use {', '.join(ALERT_SEVERITIES)}.")
    if wanted:
        statement = statement.where(Alert.severity.in_(wanted))
    total = db.scalar(select(func.count()).select_from(statement.subquery()))
    items = db.scalars(
        statement.order_by(Alert.created_at.desc(), Alert.id.desc()).limit(limit).offset(offset)
    ).all()
    return AlertList(total=total, items=items)


@router.get("/stats", response_model=Stats)
def stats(request: Request, since: str = "24h", db: Session = Depends(get_db)):
    """Counts, top lists and a timeline for the dashboard."""
    now = utc_now()
    cutoff = _cutoff(since)
    logs_in_range = [Log.received_at >= cutoff] if cutoff else []
    alerts_in_range = [Alert.created_at >= cutoff] if cutoff else []

    def top(column, limit=8):
        count = func.count().label("n")
        rows = db.execute(select(column, count).where(*logs_in_range, column.is_not(None))
                          .group_by(column).order_by(count.desc()).limit(limit)).all()
        return [{"name": name, "count": n} for name, n in rows]

    # Attackers hide among normal traffic, so rank sources by suspicious activity only.
    suspicious = or_(Log.event_type.in_(SUSPICIOUS_EVENTS), Log.is_malicious.is_(True))
    source_count = func.count().label("n")
    sources = db.execute(
        select(Log.source_ip, source_count, func.max(cast(Log.is_malicious, Integer)), func.max(Log.threat_score))
        .where(*logs_in_range, Log.source_ip.is_not(None), suspicious)
        .group_by(Log.source_ip).order_by(source_count.desc()).limit(8)
    ).all()
    severities = db.execute(
        select(Log.severity, func.count()).where(*logs_in_range).group_by(Log.severity).order_by(Log.severity)
    ).all()
    bucket, timeline = _timeline(db, cutoff, now)

    return Stats(
        since=since,
        bucket_seconds=bucket,
        total_logs=db.scalar(select(func.count(Log.id)).where(*logs_in_range)),
        malicious_logs=db.scalar(select(func.count(Log.id)).where(*logs_in_range, Log.is_malicious.is_(True))),
        unique_sources=db.scalar(select(func.count(func.distinct(Log.source_ip))).where(*logs_in_range)),
        total_alerts=db.scalar(select(func.count(Alert.id)).where(*alerts_in_range)),
        alerts_by_severity={
            name: n for name, n in db.execute(
                select(Alert.severity, func.count()).where(*alerts_in_range).group_by(Alert.severity)
            ).all()
        },
        logs_by_severity=[
            {"name": SEVERITIES[sev] if sev is not None else "unparsed", "count": n} for sev, n in severities
        ],
        suspicious_sources=[
            {"ip": ip, "count": n, "malicious": bool(bad), "score": score} for ip, n, bad, score in sources
        ],
        top_services=top(Log.service),
        top_events=top(Log.event_type),
        timeline=timeline,
        pipeline=_listener_status(request),
    )


def _timeline(db: Session, cutoff: datetime | None, now: datetime) -> tuple[int, list[dict]]:
    start = cutoff or db.scalar(select(func.min(Log.received_at))) or now - timedelta(hours=1)
    span = max((now - start).total_seconds(), 60)
    bucket = next((size for size in BUCKET_SIZES if span / size <= 60), BUCKET_SIZES[-1])
    first = int(start.timestamp()) // bucket * bucket
    since = datetime.fromtimestamp(first, timezone.utc)

    def counts(time_column, *extra):
        key = (cast(func.strftime("%s", time_column), Integer) // bucket).label("bucket")
        rows = db.execute(select(key, func.count(), *extra).where(time_column >= since).group_by(key)).all()
        return {row[0] * bucket: row[1:] for row in rows}

    logs = counts(Log.received_at, func.sum(cast(Log.is_malicious, Integer)))
    alerts = counts(Alert.created_at)
    buckets = []
    for moment in range(first, int(now.timestamp()) + 1, bucket):
        log_count, malicious = logs.get(moment, (0, 0))
        buckets.append({
            "start": datetime.fromtimestamp(moment, timezone.utc),
            "logs": log_count,
            "malicious": malicious or 0,
            "alerts": alerts.get(moment, (0,))[0],
        })
    return bucket, buckets
