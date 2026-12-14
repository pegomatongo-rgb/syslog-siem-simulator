import socket
import time

from fastapi.testclient import TestClient
from sqlalchemy import select

from app.main import app
from app.models import Log
from app.syslog_server import SyslogListener


def wait_for(listener, done, timeout=10.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if done(listener.snapshot()):
            return True
        time.sleep(0.05)
    return False


def send(port, *payloads):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        for payload in payloads:
            sock.sendto(payload, ("127.0.0.1", port))


def test_dashboard_is_served_with_security_headers(db):
    with TestClient(app) as client:
        page = client.get("/")
        assert page.status_code == 200 and "SIEM" in page.text
        assert "default-src 'self'" in page.headers["content-security-policy"]
        assert client.get("/api/health").json()["status"] == "ok"


def test_search_alerts_and_stats_endpoints(pipeline):
    for i in range(6):
        pipeline.process(f"<38>Dec 14 10:00:0{i} bastion01 sshd[7]: Failed password for root from 192.0.2.77 "
                         f"port 5000{i} ssh2", "10.0.0.1")
    with TestClient(app) as client:
        result = client.get("/api/logs", params={"q": "event:auth_failure", "since": "all"}).json()
        assert result["total"] == 6 and result["items"][0]["severity_name"] == "info"

        alerts = client.get("/api/alerts", params={"since": "all"}).json()
        assert [alert["alert_type"] for alert in alerts["items"]] == ["Possible Brute Force"]
        detail = client.get(f"/api/logs/{alerts['items'][0]['log_id']}").json()
        assert detail["alerts"][0]["alert_type"] == "Possible Brute Force"

        stats = client.get("/api/stats", params={"since": "1h"}).json()
        assert stats["total_logs"] == 6 and stats["total_alerts"] == 1
        assert stats["suspicious_sources"] == [{"ip": "192.0.2.77", "count": 6, "malicious": False, "score": None}]
        assert sum(bucket["logs"] for bucket in stats["timeline"]) == 6
        assert sum(bucket["alerts"] for bucket in stats["timeline"]) == 1

        assert client.get("/api/logs", params={"q": "port:abc"}).status_code == 400
        assert client.get("/api/logs", params={"since": "yesterday"}).status_code == 400
        assert client.get("/api/alerts", params={"severity": "Huge"}).status_code == 400
        assert client.get("/api/logs/999999").status_code == 404


def test_udp_listener_end_to_end(pipeline):
    listener = SyslogListener(pipeline, "127.0.0.1", 0)
    listener.start()
    try:
        send(
            listener.port,
            b"<38>Dec 14 10:15:30 fw01 sshd[1]: Failed password for root from 203.0.113.5 port 1 ssh2",
            b"<38>Dec 14 10:15:31 fw01 app: " + b"A" * 20_000,  # crashed the old 4 KB listener on Windows
            b"<38>Dec 14 10:15:32 fw01 app: bad bytes \xff\xfe here",  # invalid UTF-8
            b"<38>Dec 14 10:15:33 fw01 app: still alive",
        )
        assert wait_for(listener, lambda s: s["processed"] + s["failed"] == 4)
        status = listener.snapshot()
        assert status["running"] and status["processed"] == 4 and status["failed"] == 0
    finally:
        listener.stop()

    with pipeline.session_factory() as session:
        logs = session.scalars(select(Log).order_by(Log.id)).all()
    assert [log.sender_ip for log in logs] == ["127.0.0.1"] * 4
    assert logs[0].is_malicious and logs[0].username == "root"
    assert len(logs[1].message) == 20_000
    assert "�" in logs[2].message
    assert logs[3].message == "still alive"


def test_allowlist_rejects_unknown_senders(pipeline):
    listener = SyslogListener(pipeline, "127.0.0.1", 0, allowed_senders=["10.0.0.0/8"])
    listener.start()
    try:
        send(listener.port, b"<38>Dec 14 10:15:30 fw01 app: spoofed?")
        assert wait_for(listener, lambda s: s["received"] == 1)
        status = listener.snapshot()
        assert status["rejected"] == 1 and status["processed"] == 0
    finally:
        listener.stop()


class ExplodingPipeline:
    def process(self, *args):
        raise RuntimeError("simulated bug")


def test_listener_survives_processing_errors():
    listener = SyslogListener(ExplodingPipeline(), "127.0.0.1", 0)
    listener.start()
    try:
        send(listener.port, b"<38>Dec 14 10:15:30 fw01 app: one", b"<38>Dec 14 10:15:31 fw01 app: two")
        assert wait_for(listener, lambda s: s["failed"] == 2)
        assert listener.running
    finally:
        listener.stop()
