from datetime import datetime, timezone

from app.parser import parse_syslog

NOW = datetime(2026, 12, 14, 12, 0, tzinfo=timezone.utc)


def test_rfc3164_line_is_fully_parsed():
    log = parse_syslog("<38>Dec 14 10:15:30 fw01 sshd[1234]: Failed password for root from 203.0.113.5 "
                       "port 51234 ssh2\n", now=NOW)
    assert log["parsed"] is True and log["syslog_format"] == "rfc3164"
    assert (log["priority"], log["facility"], log["severity"]) == (38, 4, 6)  # auth.info
    assert (log["hostname"], log["service"], log["pid"]) == ("fw01", "sshd", 1234)
    assert log["message"] == "Failed password for root from 203.0.113.5 port 51234 ssh2"
    assert (log["source_ip"], log["username"], log["port"]) == ("203.0.113.5", "root", 51234)
    assert log["event_time"].tzinfo is not None
    assert log["raw"].endswith("ssh2")  # trailing newline removed


def test_missing_pri_defaults_to_user_notice():
    log = parse_syslog("Dec 14 10:15:30 web01 nginx: GET /login HTTP/1.1 from 8.8.8.8", now=NOW)
    assert log["parsed"] is True
    assert (log["priority"], log["facility"], log["severity"]) == (13, 1, 5)
    assert log["source_ip"] == "8.8.8.8"


def test_rfc5424_with_structured_data_and_bom():
    raw = ('<165>1 2026-12-14T10:00:00.003Z api01 payments 4021 TXN [meta seq="1" note="a \\] b"] '
           '﻿Payment declined for carol from 10.0.0.21')
    log = parse_syslog(raw, now=NOW)
    assert log["syslog_format"] == "rfc5424"
    assert (log["facility"], log["severity"]) == (20, 5)  # local4.notice
    assert (log["hostname"], log["service"], log["pid"]) == ("api01", "payments", 4021)
    assert log["event_time"] == datetime(2026, 12, 14, 10, 0, 0, 3000, tzinfo=timezone.utc)
    assert log["message"] == "Payment declined for carol from 10.0.0.21"
    assert log["source_ip"] == "10.0.0.21"


def test_rfc5424_nil_values():
    log = parse_syslog("<14>1 - - - - - -", now=NOW)
    assert log["parsed"] is True
    assert log["hostname"] is None and log["service"] is None and log["event_time"] is None


def test_rsyslog_high_precision_timestamp():
    log = parse_syslog("<30>2026-12-14T10:15:30.123456+01:00 db01 systemd[1]: Started Session 4.", now=NOW)
    assert log["parsed"] is True and log["service"] == "systemd"
    assert log["event_time"] == datetime(2026, 12, 14, 9, 15, 30, 123456, tzinfo=timezone.utc)


def test_unknown_format_is_kept_not_dropped():
    log = parse_syslog("just some text from 10.1.2.3", now=NOW)
    assert log["parsed"] is False and log["priority"] is None
    assert log["message"] == "just some text from 10.1.2.3"
    assert log["source_ip"] == "10.1.2.3"


def test_pri_outside_valid_range_is_not_trusted():
    log = parse_syslog("<999>Dec 14 10:15:30 fw01 sshd: hello", now=NOW)
    assert log["parsed"] is False and log["priority"] is None


def test_valid_pri_with_unknown_body_keeps_priority():
    log = parse_syslog("<189>%ASA-5-111008: User 'enable_15' executed the 'write memory' command", now=NOW)
    assert log["parsed"] is False
    assert (log["facility"], log["severity"]) == (23, 5)
    assert log["message"].startswith("%ASA-5-111008")


def test_year_rollover_uses_last_year():
    new_year = datetime(2027, 1, 1, 12, 0, tzinfo=timezone.utc)
    log = parse_syslog("<38>Dec 31 11:00:00 fw01 sshd: late log", now=new_year)
    assert log["event_time"].year == 2026


def test_oversized_pid_is_ignored_instead_of_breaking_storage():
    log = parse_syslog("<38>Dec 14 10:15:30 fw01 sshd[99999999999999999999]: hi", now=NOW)
    assert log["pid"] is None


def test_null_bytes_are_removed():
    assert "\x00" not in parse_syslog("<38>Dec 14 10:15:30 fw01 app: a\x00b", now=NOW)["raw"]
