import pytest
from sqlalchemy import func, select, text

from app.models import Log
from app.search import QueryError, compile_query

LINES = [
    "<38>Dec 14 10:00:00 bastion01 sshd[100]: Failed password for root from 203.0.113.5 port 50001 ssh2",
    "<38>Dec 14 10:00:01 bastion01 sshd[100]: Failed password for invalid user admin from 192.0.2.77 port 50002 ssh2",
    "<86>Dec 14 10:00:02 web01 sshd[101]: Accepted publickey for deploy from 10.0.0.8 port 50003 ssh2",
    '<190>Dec 14 10:00:03 web01 nginx: 198.51.100.23 - - [14/Dec/2026:10:00:03 +0000] "GET /wp-login.php HTTP/1.1" 404 153',
    "<4>Dec 14 10:00:04 fw01 kernel: [UFW BLOCK] IN=eth0 OUT= SRC=203.0.113.66 DST=10.0.0.5 PROTO=TCP SPT=4444 DPT=23",
    "<27>Dec 14 10:00:05 db01 systemd[1]: nginx.service: Failed with result 'exit-code'.",
]


@pytest.fixture
def logs(pipeline):
    """Store LINES and return {database id: position in LINES}."""
    return {pipeline.process(line, sender_ip="10.0.0.1"): index for index, line in enumerate(LINES)}


def matches(db, logs, query):
    where, params = compile_query(query)
    with db() as session:
        ids = session.scalars(select(Log.id).where(text(where).bindparams(**params))).all()
    return sorted(logs[log_id] for log_id in ids)


@pytest.mark.parametrize("query, expected", [
    ("", [0, 1, 2, 3, 4, 5]),
    ("*", [0, 1, 2, 3, 4, 5]),
    ("failed password", [0, 1]),
    ('"failed password"', [0, 1]),
    ("fail*", [0, 1, 5]),
    ('"wp-login"', [3]),
    ("203.0.113.66", [4]),
    ("service:sshd", [0, 1, 2]),
    ("service:SSHD", [0, 1, 2]),
    ("host:web*", [2, 3]),
    ("src:203.0.113.5", [0]),
    ("src:203.0.113.0/24", [0, 4]),
    ("ip:10.0.0.5", [4]),
    ("dst:10.0.0.0/8", [4]),
    ("user:root OR user:admin", [0, 1]),
    ("(user:root OR user:admin) AND host:bastion01", [0, 1]),
    ("event:auth_failure AND NOT user:root", [1]),
    ("-service:sshd", [3, 4, 5]),
    ("NOT user:root", [1, 2, 3, 4, 5]),
    ("user:*", [0, 1, 2]),
    ("severity:<=4", [4, 5]),
    ("severity:warning", [4]),
    ("severity:[3 TO 4]", [4, 5]),
    ("facility:auth", [0, 1]),
    ("port:[1 TO 1024]", [4]),
    ("port:>50001", [1, 2]),
    ("malicious:true", [0, 3, 4]),
    ("malicious:false", [1, 2, 5]),
    ("intel:blocklist*", [0, 3, 4]),
    ("score:>=100", [0, 3, 4]),
    ("sender:10.0.0.1 AND parsed:true", [0, 1, 2, 3, 4, 5]),
    ("fe80::1", []),
])
def test_queries(db, logs, query, expected):
    assert matches(db, logs, query) == expected


@pytest.mark.parametrize("query, message", [
    ("nosuchfield:1", "Unknown field"),
    ("port:abc", "not a number"),
    ("src:300.1.1.1", "not a valid IP address"),
    ("src:10.0.0.0/99", "not a valid IP range"),
    ("(service:sshd", "never closed"),
    ("service:sshd)", "without a matching"),
    ('"unclosed', "never closed"),
    ("service:", "Missing a value"),
    ("user:root AND", "ends too early"),
    ("malicious:maybe", "malicious:true"),
    ("host:>5", "can't use ranges"),
    ("x" * 600, "too long"),
    ("(" * 30 + "a" + ")" * 30, "nested too deeply"),
])
def test_bad_queries_get_a_helpful_error(query, message):
    with pytest.raises(QueryError, match=message):
        compile_query(query)


def test_sql_injection_attempts_are_inert(db, logs):
    assert matches(db, logs, "host:\"x' OR '1'='1\"") == []
    assert matches(db, logs, '"x\' OR 1=1; DROP TABLE logs; --"') == []
    with pytest.raises(QueryError):
        compile_query("src:\"1.1.1.1' OR '1'='1\"")
    with db() as session:
        assert session.scalar(select(func.count(Log.id))) == len(LINES)
