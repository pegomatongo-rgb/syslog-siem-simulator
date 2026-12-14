from app.extractor import extract_iocs


def test_openssh_invalid_user_line():
    iocs = extract_iocs("Failed password for invalid user admin from 203.0.113.5 port 51234 ssh2")
    assert iocs == {"source_ip": "203.0.113.5", "dest_ip": None, "port": 51234, "username": "admin"}


def test_sshd_invalid_user_and_pam_lines():
    assert extract_iocs("Invalid user oracle from 203.0.113.5 port 4242")["username"] == "oracle"
    pam = extract_iocs("pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh "
                       "ruser= rhost=198.51.100.23  user=root")
    assert (pam["source_ip"], pam["username"]) == ("198.51.100.23", "root")


def test_cron_session_user():
    assert extract_iocs("pam_unix(cron:session): session opened for user root by (uid=0)")["username"] == "root"


def test_invalid_ip_is_rejected():
    assert extract_iocs("Connection from 999.999.999.999 refused")["source_ip"] is None


def test_arrow_gives_source_and_destination():
    iocs = extract_iocs("Blocked 10.0.0.5 -> 198.51.100.7 port 443")
    assert (iocs["source_ip"], iocs["dest_ip"], iocs["port"]) == ("10.0.0.5", "198.51.100.7", 443)


def test_iptables_fields():
    iocs = extract_iocs("[UFW BLOCK] IN=eth0 OUT= SRC=203.0.113.66 DST=10.0.0.5 LEN=60 PROTO=TCP "
                        "SPT=51515 DPT=22 SYN")
    assert (iocs["source_ip"], iocs["dest_ip"], iocs["port"]) == ("203.0.113.66", "10.0.0.5", 22)


def test_destination_mentioned_before_source():
    iocs = extract_iocs("Connection to 10.0.0.1 from 192.0.2.44 closed")
    assert (iocs["source_ip"], iocs["dest_ip"]) == ("192.0.2.44", "10.0.0.1")


def test_ipv6_source_and_clock_times():
    iocs = extract_iocs("Accepted publickey for deploy from 2001:db8::42 port 50022 ssh2 at 10:15:30")
    assert (iocs["source_ip"], iocs["username"]) == ("2001:db8::42", "deploy")


def test_ip_at_end_of_sentence_and_version_numbers():
    assert extract_iocs("Banned 192.0.2.9.")["source_ip"] == "192.0.2.9"
    assert extract_iocs("Upgraded package to 1.2.3.4.5")["source_ip"] is None
