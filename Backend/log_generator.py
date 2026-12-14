"""Send simulated syslog traffic (normal activity plus attacks) to the SIEM over UDP.

Run from the Backend folder while the SIEM is running:
    python log_generator.py                 endless mixed traffic, about 2 messages a second
    python log_generator.py --demo          a short scripted attack story, then exit
    python log_generator.py --rate 20 --count 1000
    python log_generator.py --backfill 60   store an hour of simulated history right away
                                            (written straight to the database, for demos)

Attacker addresses come from the RFC 5737 documentation ranges (192.0.2.0/24, 198.51.100.0/24,
203.0.113.0/24), which never belong to real hosts. Two of them are on data/blocklists/local.txt
("known bad"), the others can only be caught by the behaviour-based detection rules.
"""
import argparse
import random
import socket
import time
from collections import deque
from datetime import datetime, timedelta, timezone

from app import config

_clock: datetime | None = None  # set while backfilling history; otherwise the real time is used


def _now() -> datetime:
    """The simulated 'current' time, in the local time zone (like a real server's syslog)."""
    return (_clock or datetime.now(timezone.utc)).astimezone()

MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
FACILITY = {"kern": 0, "mail": 2, "daemon": 3, "auth": 4, "cron": 9, "authpriv": 10, "local4": 20, "local7": 23}
SEVERITY = {"err": 3, "warning": 4, "notice": 5, "info": 6}

INTERNAL_IPS = ["10.0.0.5", "10.0.0.8", "10.0.0.12", "10.0.0.21", "192.168.1.20", "192.168.1.34"]
VISITOR_IPS = ["198.51.100.140", "192.0.2.10", "203.0.113.200"]  # outside, but not on any list
KNOWN_BAD_IPS = ["203.0.113.66", "198.51.100.23"]  # on data/blocklists/local.txt
UNKNOWN_ATTACKER_IPS = ["192.0.2.77", "192.0.2.91"]  # not listed: only behaviour gives them away
STAFF = ["alice", "bob", "deploy", "carol"]
GUESSED_USERS = ["root", "admin", "oracle", "test", "ubuntu", "postgres", "git", "guest"]
HOSTS = ["web01", "web02", "db01", "bastion01", "fw01", "api01"]


def bsd(facility: str, severity: str, host: str, tag: str, message: str, pid: int | None = None) -> str:
    """An RFC 3164 line: <PRI>Mmm dd hh:mm:ss host tag[pid]: message"""
    now = _now()
    stamp = f"{MONTHS[now.month - 1]} {now.day:>2} {now:%H:%M:%S}"
    program = f"{tag}[{pid}]" if pid else tag
    return f"<{FACILITY[facility] * 8 + SEVERITY[severity]}>{stamp} {host} {program}: {message}"


def rfc5424(facility: str, severity: str, host: str, app: str, pid: int, msgid: str, sd: str,
            message: str) -> str:
    """An RFC 5424 line: <PRI>1 ISO-TIMESTAMP host app procid msgid [structured-data] message"""
    stamp = _now().astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    return f"<{FACILITY[facility] * 8 + SEVERITY[severity]}>1 {stamp} {host} {app} {pid} {msgid} {sd} {message}"


def _client_port() -> int:
    return random.randint(40000, 65000)


def _web_access(ip: str, path: str, status: int, agent: str = "Mozilla/5.0") -> str:
    now = _now().astimezone(timezone.utc)
    stamp = f"{now.day:02d}/{MONTHS[now.month - 1]}/{now:%Y:%H:%M:%S} +0000"
    return bsd("local7", "info", random.choice(["web01", "web02"]), "nginx",
               f'{ip} - - [{stamp}] "GET {path} HTTP/1.1" {status} {random.randint(150, 9000)} "-" "{agent}"')


def _ufw_block(ip: str, dest_port: int) -> str:
    return bsd("kern", "warning", "fw01", "kernel",
               f"[UFW BLOCK] IN=eth0 OUT= SRC={ip} DST=10.0.0.5 LEN=60 TTL=50 PROTO=TCP "
               f"SPT={_client_port()} DPT={dest_port} SYN")


def normal_event() -> str:
    roll = random.random()
    pid = random.randint(1000, 30000)
    if roll < 0.30:
        return _web_access(random.choice(INTERNAL_IPS + VISITOR_IPS),
                           random.choice(["/", "/login", "/api/orders", "/static/app.js", "/health"]),
                           random.choice([200] * 8 + [301, 404]))
    if roll < 0.45:
        return bsd("authpriv", "info", random.choice(HOSTS), "sshd",
                   f"Accepted publickey for {random.choice(STAFF)} from {random.choice(INTERNAL_IPS)} "
                   f"port {_client_port()} ssh2: ED25519 SHA256:{random.randbytes(6).hex()}", pid)
    if roll < 0.55:
        return bsd("cron", "info", random.choice(HOSTS), "CRON",
                   "pam_unix(cron:session): session opened for user root by (uid=0)", pid)
    if roll < 0.63:
        return bsd("daemon", "info", random.choice(HOSTS), "systemd", random.choice([
            "Started Daily apt download activities.",
            "Finished Cleanup of Temporary Directories.",
            "Started Session 42 of User alice.",
        ]), 1)
    if roll < 0.69:
        user = random.choice(STAFF[:2])
        return bsd("authpriv", "notice", "bastion01", "sudo",
                   f"{user} : TTY=pts/0 ; PWD=/home/{user} ; USER=root ; COMMAND=/usr/bin/systemctl restart nginx")
    if roll < 0.76:
        return _ufw_block(random.choice(VISITOR_IPS), random.choice([23, 445, 3389, 8080]))
    if roll < 0.86:
        order = random.randint(10000, 99999)
        return rfc5424("local4", random.choice(["info", "notice"]), "api01", "payments", pid, "TXN",
                       f'[meta sequenceId="{order}"]',
                       f"Payment approved order={order} user={random.choice(STAFF)} "
                       f"client={random.choice(INTERNAL_IPS)}")
    if roll < 0.93:
        return random.choice([
            bsd("daemon", "err", "web02", "systemd", "nginx.service: Failed with result 'exit-code'.", 1),
            bsd("kern", "err", "db01", "kernel", "Out of memory: Killed process 4242 (java) total-vm:8123456kB"),
        ])
    return bsd("mail", "warning", "api01", "postfix/smtpd",
               f"warning: hostname mail.example.net does not resolve to address {random.choice(VISITOR_IPS)}", pid)


# Attack campaigns: each returns a list of log lines, sent in order.
def brute_force(ip: str, host: str, attempts: int = 8) -> list[str]:
    pid = random.randint(1000, 30000)
    return [bsd("auth", "info", host, "sshd",
                f"Failed password for {random.choice(['root', 'admin'])} from {ip} port {_client_port()} ssh2", pid)
            for _ in range(attempts)]


def password_spray(ip: str, host: str, users: int = 5) -> list[str]:
    pid = random.randint(1000, 30000)
    return [bsd("auth", "info", host, "sshd",
                f"Failed password for invalid user {user} from {ip} port {_client_port()} ssh2", pid)
            for user in random.sample(GUESSED_USERS, users)]


def compromise(ip: str, host: str) -> list[str]:
    pid = random.randint(1000, 30000)
    return brute_force(ip, host, 6) + [
        bsd("auth", "info", host, "sshd", f"Accepted password for root from {ip} port {_client_port()} ssh2", pid)]


def web_scan(ip: str) -> list[str]:
    return [_web_access(ip, path, 404, "Mozilla/5.0 zgrab/0.x")
            for path in ["/wp-login.php", "/.env", "/phpmyadmin/", "/.git/config", "/admin/config.php"]]


def firewall_probe(ip: str) -> list[str]:
    return [_ufw_block(ip, port) for port in (22, 23, 445, 3389)]


def random_campaign() -> list[str]:
    attacker = random.choice(KNOWN_BAD_IPS + UNKNOWN_ATTACKER_IPS)
    host = random.choice(["bastion01", "web01", "db01"])
    return random.choice([
        lambda: brute_force(attacker, host),
        lambda: password_spray(attacker, host),
        lambda: compromise(attacker, host),
        lambda: web_scan(attacker),
        lambda: firewall_probe(attacker),
    ])()


def demo_story() -> list[str]:
    """A fixed sequence that triggers every detection rule once."""
    random.seed(7)
    story = [normal_event() for _ in range(15)]
    story += web_scan("203.0.113.66")  # known-bad IP: threat-intel alert
    story += [normal_event() for _ in range(5)]
    story += brute_force("192.0.2.77", "bastion01")  # unlisted IP: caught by behaviour
    story += [normal_event() for _ in range(5)]
    story += password_spray("198.51.100.23", "web01")  # one IP, many usernames
    story += [normal_event() for _ in range(5)]
    story += compromise("192.0.2.91", "db01")  # brute force, then a successful login
    story += firewall_probe("203.0.113.66")
    story += [normal_event() for _ in range(15)]
    return story


def backfill(minutes: int, per_minute: int = 30) -> None:
    """Store simulated history for the last `minutes` directly in the SIEM database (no UDP),
    so a fresh install has a populated dashboard. Detection rules run on it as usual."""
    global _clock
    from app.database import init_db
    from app.pipeline import Pipeline

    init_db()
    pipeline = Pipeline()
    end = datetime.now(timezone.utc)
    total = minutes * per_minute
    pending: deque = deque()
    for i in range(total):
        _clock = end - timedelta(minutes=minutes) * (1 - i / total)
        if not pending and random.random() < 0.006:
            pending.extend(random_campaign())
        message = pending.popleft() if pending and random.random() < 0.6 else normal_event()
        pipeline.process(message, sender_ip="127.0.0.1", received_at=_clock)
    _clock = None
    print(f"Stored {total} simulated logs covering the last {minutes} minutes in {config.DATABASE_PATH}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Send simulated syslog traffic to the SIEM.")
    parser.add_argument("--host", default="127.0.0.1", help="SIEM address (default 127.0.0.1)")
    parser.add_argument("--port", type=int, default=config.SYSLOG_PORT,
                        help=f"SIEM UDP port (default {config.SYSLOG_PORT}, from SYSLOG_PORT)")
    parser.add_argument("--rate", type=float, default=2.0, help="messages per second (default 2)")
    parser.add_argument("--count", type=int, default=0, help="stop after this many messages (0 = never)")
    parser.add_argument("--demo", action="store_true", help="send a scripted attack story and exit")
    parser.add_argument("--quiet", action="store_true", help="don't print each message")
    parser.add_argument("--backfill", type=int, metavar="MINUTES",
                        help="store MINUTES of simulated history straight in the database, then exit")
    args = parser.parse_args()
    if args.backfill:
        backfill(args.backfill)
        return

    sock = socket.socket(socket.AF_INET6 if ":" in args.host else socket.AF_INET, socket.SOCK_DGRAM)
    pending = deque(demo_story()) if args.demo else deque()
    rate = 25.0 if args.demo and args.rate == 2.0 else args.rate
    sent = 0
    print(f"Sending syslog to udp://{args.host}:{args.port} at {rate:g} msg/s (Ctrl+C to stop)")
    try:
        while not (args.count and sent >= args.count):
            if args.demo:
                if not pending:
                    break
                message = pending.popleft()
            else:
                if not pending and (sent == 10 or random.random() < 0.01):
                    pending.extend(random_campaign())
                message = pending.popleft() if pending and random.random() < 0.6 else normal_event()
            try:
                sock.sendto(message.encode("utf-8"), (args.host, args.port))
            except OSError as exc:  # e.g. nothing listening (Windows reports it on the next send)
                print(f"Send failed ({exc}). Is the SIEM running on port {args.port}?")
            sent += 1
            if not args.quiet:
                print(message)
            time.sleep(1 / rate)
    except KeyboardInterrupt:
        pass
    finally:
        sock.close()
    print(f"Sent {sent} messages.")


if __name__ == "__main__":
    main()
