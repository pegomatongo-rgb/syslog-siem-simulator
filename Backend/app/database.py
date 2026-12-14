"""SQLite engine, sessions and schema: the tables plus an FTS5 full-text index."""
import ipaddress
from datetime import timezone
from functools import lru_cache

from sqlalchemy import DateTime, create_engine, event, text
from sqlalchemy.engine import URL
from sqlalchemy.orm import declarative_base, sessionmaker
from sqlalchemy.types import TypeDecorator

from app import config

engine = create_engine(
    URL.create("sqlite", database=str(config.DATABASE_PATH)),
    # The syslog worker thread writes while API request threads read.
    connect_args={"check_same_thread": False, "timeout": 30},
)
SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
Base = declarative_base()


class UTCDateTime(TypeDecorator):
    """SQLite has no time zones: store naive UTC and hand back timezone-aware UTC datetimes."""

    impl = DateTime
    cache_ok = True

    def process_bind_param(self, value, dialect):
        if value is not None and value.tzinfo is not None:
            value = value.astimezone(timezone.utc).replace(tzinfo=None)
        return value

    def process_result_value(self, value, dialect):
        return value.replace(tzinfo=timezone.utc) if value is not None else None


@lru_cache(maxsize=1024)
def _network(cidr: str):
    return ipaddress.ip_network(cidr, strict=False)


def ip_in_network(ip, cidr) -> int:
    """SQL function behind CIDR searches such as src:10.0.0.0/8."""
    if not ip or not cidr:
        return 0
    try:
        return int(ipaddress.ip_address(ip) in _network(cidr))
    except ValueError:
        return 0


@event.listens_for(engine, "connect")
def _configure_connection(dbapi_connection, _connection_record):
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA journal_mode=WAL")  # readers don't block the writer
    cursor.execute("PRAGMA synchronous=NORMAL")
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.close()
    dbapi_connection.create_function("ip_in_network", 2, ip_in_network, deterministic=True)


# Full-text index over the raw log line, kept in sync with the logs table by triggers.
FTS_SCHEMA = (
    "CREATE VIRTUAL TABLE IF NOT EXISTS logs_fts USING fts5(raw, content='logs', content_rowid='id')",
    """CREATE TRIGGER IF NOT EXISTS logs_fts_insert AFTER INSERT ON logs BEGIN
           INSERT INTO logs_fts(rowid, raw) VALUES (new.id, new.raw);
       END""",
    """CREATE TRIGGER IF NOT EXISTS logs_fts_delete AFTER DELETE ON logs BEGIN
           INSERT INTO logs_fts(logs_fts, rowid, raw) VALUES ('delete', old.id, old.raw);
       END""",
    """CREATE TRIGGER IF NOT EXISTS logs_fts_update AFTER UPDATE OF raw ON logs BEGIN
           INSERT INTO logs_fts(logs_fts, rowid, raw) VALUES ('delete', old.id, old.raw);
           INSERT INTO logs_fts(rowid, raw) VALUES (new.id, new.raw);
       END""",
)


def init_db() -> None:
    """Create the tables and the search index if they don't exist yet."""
    from app import models  # noqa: F401  (importing registers the tables on Base.metadata)

    config.DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)
    Base.metadata.create_all(bind=engine)
    with engine.begin() as connection:
        for statement in FTS_SCHEMA:
            connection.execute(text(statement))
