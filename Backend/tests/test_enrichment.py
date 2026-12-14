from app.enrichment import ThreatIntel


class FakeResponse:
    def __init__(self, status_code, payload=None):
        self.status_code = status_code
        self.ok = 200 <= status_code < 300
        self._payload = payload or {}

    def json(self):
        return self._payload


class FakeHTTP:
    """Stands in for requests.Session so tests never call the real AbuseIPDB API."""

    def __init__(self, *responses):
        self.responses = list(responses)
        self.calls = []

    def get(self, url, params=None, headers=None, timeout=None):
        self.calls.append(params["ipAddress"])
        return self.responses.pop(0)


def test_blocklist_ips_and_ranges(tmp_path):
    (tmp_path / "local.txt").write_text("203.0.113.0/25  # demo\n198.51.100.23\nnot-an-ip\n")
    intel = ThreatIntel(tmp_path)
    reputation = intel.lookup("203.0.113.66")
    assert reputation.malicious and reputation.score == 100 and reputation.source == "blocklist:local"
    assert intel.lookup("203.0.113.200") is None
    assert intel.lookup("198.51.100.23").source == "blocklist:local"


def test_feed_name_and_semicolon_comments(tmp_path):
    (tmp_path / "spamhaus_drop.txt").write_text("; Spamhaus DROP List\n1.10.16.0/20 ; SBL256894\n")
    assert ThreatIntel(tmp_path).lookup("1.10.20.5").source == "blocklist:spamhaus_drop"


def test_enrich_uses_the_worst_ip_in_the_message(tmp_path):
    (tmp_path / "local.txt").write_text("198.51.100.23\n")
    record = {"source_ip": "10.0.0.5", "dest_ip": "198.51.100.23"}
    ThreatIntel(tmp_path).enrich(record)
    assert record["is_malicious"] and record["threat_ip"] == "198.51.100.23"


def test_abuseipdb_is_cached_and_never_sent_private_ips(tmp_path, db):
    intel = ThreatIntel(tmp_path, api_key="test-key", session_factory=db)
    intel._http = FakeHTTP(FakeResponse(200, {"data": {"abuseConfidenceScore": 87, "countryCode": "NL",
                                                       "totalReports": 12}}))
    first = intel.lookup("8.8.4.4")
    second = intel.lookup("8.8.4.4")  # answered from the cache table
    assert first.malicious and first.score == 87 and first.country == "NL"
    assert second == first
    assert intel.lookup("10.0.0.5") is None  # private address: not sent
    assert intel._http.calls == ["8.8.4.4"]


def test_abuseipdb_rate_limit_pauses_lookups(tmp_path, db):
    intel = ThreatIntel(tmp_path, api_key="test-key", session_factory=db)
    intel._http = FakeHTTP(FakeResponse(429))
    assert intel.lookup("8.8.8.8") is None
    assert intel.lookup("1.1.1.1") is None  # paused: no second request
    assert intel._http.calls == ["8.8.8.8"]
