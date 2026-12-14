from datetime import datetime, timedelta, timezone

from app.detection import DetectionEngine, classify_event

T0 = datetime(2026, 12, 14, 12, 0, tzinfo=timezone.utc)


def failure(ip, user="root", at=T0):
    return {"event_type": "auth_failure", "source_ip": ip, "username": user, "received_at": at}


def alert_types(alerts):
    return [alert["alert_type"] for alert in alerts]


def test_classify_event():
    assert classify_event("Failed password for root from 1.2.3.4 port 22 ssh2") == "auth_failure"
    assert classify_event("Invalid user oracle from 1.2.3.4") == "auth_failure"
    assert classify_event("pam_unix(sshd:auth): authentication failure; rhost=1.2.3.4 user=root") == "auth_failure"
    assert classify_event("Accepted publickey for deploy from 10.0.0.8 port 50022 ssh2") == "auth_success"
    assert classify_event("[UFW BLOCK] IN=eth0 SRC=1.2.3.4") == "connection_blocked"
    assert classify_event('1.2.3.4 - - [x] "GET / HTTP/1.1" 200 5') == "http_request"
    assert classify_event("Started Session 4.") is None


def test_brute_force_fires_once_per_window_not_once_per_failure():
    engine = DetectionEngine()
    alerts = []
    for i in range(20):
        alerts += engine.process(failure("203.0.113.5", at=T0 + timedelta(seconds=i)))
    assert alert_types(alerts) == ["Possible Brute Force"]

    later = []  # the attack continues after the 5-minute window: exactly one new alert
    for i in range(5):
        later += engine.process(failure("203.0.113.5", at=T0 + timedelta(minutes=6, seconds=i)))
    assert alert_types(later) == ["Possible Brute Force"]


def test_slow_failures_outside_the_window_do_not_alert():
    engine = DetectionEngine()
    alerts = []
    for i in range(10):
        alerts += engine.process(failure("203.0.113.5", at=T0 + timedelta(minutes=2 * i)))
    assert alerts == []


def test_password_spraying():
    engine = DetectionEngine()
    alerts = []
    for i, user in enumerate(["admin", "oracle", "test", "ubuntu"]):
        alerts += engine.process(failure("198.51.100.23", user=user, at=T0 + timedelta(seconds=i)))
    assert alert_types(alerts) == ["Possible Password Spraying"]


def test_success_after_brute_force_is_critical():
    engine = DetectionEngine()
    for i in range(5):
        engine.process(failure("192.0.2.91", at=T0 + timedelta(seconds=i)))
    alerts = engine.process({"event_type": "auth_success", "source_ip": "192.0.2.91", "username": "root",
                             "received_at": T0 + timedelta(minutes=2)})
    assert [(a["severity"], a["alert_type"]) for a in alerts] == [("Critical", "Possible Account Compromise")]


def test_normal_success_is_quiet():
    engine = DetectionEngine()
    assert engine.process({"event_type": "auth_success", "source_ip": "10.0.0.8", "username": "deploy",
                           "received_at": T0}) == []


def test_known_bad_ip_alerts_once_per_hour():
    engine = DetectionEngine()
    log = {"is_malicious": True, "threat_ip": "203.0.113.66", "threat_source": "blocklist:local",
           "threat_score": 100, "received_at": T0}
    assert alert_types(engine.process(log)) == ["Known Malicious IP"]
    assert engine.process({**log, "received_at": T0 + timedelta(minutes=30)}) == []
    assert alert_types(engine.process({**log, "received_at": T0 + timedelta(minutes=61)})) == ["Known Malicious IP"]


def test_memory_stays_bounded_under_a_flood_of_fake_ips():
    engine = DetectionEngine(max_tracked_ips=1000)
    for i in range(50_000):
        ip = f"10.{i >> 16 & 255}.{i >> 8 & 255}.{i & 255}"
        engine.process(failure(ip, at=T0 + timedelta(milliseconds=i)))
    assert engine.tracked_keys() <= 2 * 1000  # two windows, each capped


def test_ips_that_go_quiet_are_forgotten():
    engine = DetectionEngine()
    for i in range(1000):
        engine.process(failure(f"10.0.{i >> 8}.{i & 255}", at=T0))
    engine.process(failure("192.0.2.1", at=T0 + timedelta(hours=1)))
    assert engine.tracked_keys() <= 2
