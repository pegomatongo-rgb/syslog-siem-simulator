"""Pull indicators out of free-text log messages: source/destination IP, port and username."""
import ipaddress
import re

# Candidates only; every match is validated with the ipaddress module (so 999.1.1.1 is rejected).
_IPV4 = r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?!\.?\d)"
_IPV6 = r"(?<![\w:.])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:]|\.\d)"
IP_CANDIDATE_RE = re.compile(_IPV4 + "|" + _IPV6)

# Words just before / after an IP that tell us which side of the connection it is.
_OPEN = r"\s*[=:]?\s*[\"'\[(]?$"
SOURCE_HINT_RE = re.compile(r"\b(?:from|src\w*|source\w*|rhost|client\w*|remote\w*|attacker)" + _OPEN, re.I)
DEST_HINT_RE = re.compile(r"(?:\b(?:to|dst\w*|dest\w*|destination\w*|target\w*)|->|=>)" + _OPEN, re.I)
ARROW_AFTER_RE = re.compile(r"[\"'\])]?(?::\d{1,5})?\s*(?:->|=>)")

PORT_PATTERNS = (
    re.compile(r"\bDPT=(\d{1,5})\b"),  # iptables / ufw destination port
    re.compile(r"\b(?:dst|dest|destination)_?port\s*[=:]\s*(\d{1,5})\b", re.I),
    re.compile(r"\bport\s*[=:]?\s*(\d{1,5})\b", re.I),
)

_USER = r"(?P<user>[^\s()\[\]\"';,]+)"
USER_PATTERNS = (
    re.compile(r"\binvalid user " + _USER, re.I),  # sshd: "Invalid user oracle from ..."
    re.compile(r"\bfor " + _USER + r" from\b", re.I),  # sshd: "Failed password for root from ..."
    re.compile(r"\bfor user " + _USER, re.I),  # PAM: "session opened for user root by ..."
    re.compile(r"\b(?:user|username|account|login)\s*[=:]\s*[\"']?" + _USER, re.I),  # "user=root"
)
NOT_USERNAMES = {"from", "by", "to", "-"}


def find_ips(message: str) -> list[tuple[str, str | None]]:
    """All valid IPs in order of appearance, each labelled 'src', 'dst' or None."""
    found = []
    for match in IP_CANDIDATE_RE.finditer(message):
        try:
            ip = ipaddress.ip_address(match.group(0))
        except ValueError:
            continue
        if ip.is_unspecified:
            continue
        before = message[max(0, match.start() - 24) : match.start()]
        after = message[match.end() : match.end() + 12]
        if ARROW_AFTER_RE.match(after) or SOURCE_HINT_RE.search(before):
            role = "src"
        elif DEST_HINT_RE.search(before):
            role = "dst"
        else:
            role = None
        found.append((str(ip), role))
    return found


def _port(message: str) -> int | None:
    for pattern in PORT_PATTERNS:
        match = pattern.search(message)
        if match and int(match.group(1)) <= 65535:
            return int(match.group(1))
    return None


def _username(message: str) -> str | None:
    for pattern in USER_PATTERNS:
        match = pattern.search(message)
        if match:
            user = match.group("user").strip(".:<>")[:64]
            if user and user.lower() not in NOT_USERNAMES:
                return user
    return None


def extract_iocs(message: str) -> dict:
    ips = find_ips(message)
    source = next((ip for ip, role in ips if role == "src"), None)
    dest = next((ip for ip, role in ips if role == "dst" and ip != source), None)
    unlabelled = [ip for ip, role in ips if role is None and ip not in (source, dest)]
    if source is None and unlabelled:
        source = unlabelled.pop(0)
    if dest is None and unlabelled:
        dest = unlabelled.pop(0)
    return {
        "source_ip": source,
        "dest_ip": dest,
        "port": _port(message),
        "username": _username(message),
    }
