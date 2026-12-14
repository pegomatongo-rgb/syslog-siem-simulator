# SIEM Simulator: Syslog Threat Feed Aggregator

A small, working SIEM (Security Information and Event Management system) built from scratch in Python. It receives syslog from machines on the network, parses each line into structured fields, checks the IPs against threat-intelligence feeds, runs detection rules, and stores everything in SQLite with full-text search. A web dashboard shows alerts and trends and lets you hunt through the logs with a Lucene/Kibana-style query language.

[![Open in GitHub Codespaces](https://github.com/codespaces/badge.svg)](https://codespaces.new/pegomatongo-rgb/syslog-siem-simulator?quickstart=1)

![Dashboard: summary tiles, logs over time with malicious traffic highlighted, top suspicious IPs and recent alerts](docs/dashboard.png)

## What it does

```mermaid
flowchart LR
    A[Servers, firewalls,<br/>log_generator.py] -- "UDP syslog" --> B[Receiver thread]
    B -- "bounded queue" --> C[Worker thread]
    C --> D[Parse<br/>RFC 3164 / 5424]
    D --> E[Extract<br/>IPs, port, user]
    E --> F[Enrich<br/>blocklists + AbuseIPDB]
    F --> G[Detect<br/>correlation rules]
    G --> H[(SQLite + FTS5)]
    H --> I[REST API]
    I --> J[Dashboard]
```

- **Ingest:** a multi-threaded UDP syslog server (`socketserver`). One thread only reads packets; a worker thread does the slow work. A slow threat-intel lookup never blocks the socket, and a bad packet can't crash the listener.
- **Parse:** custom regular expressions for both syslog formats (RFC 3164 and RFC 5424), including the priority number (decoded into facility and severity), structured data and rsyslog's high-precision timestamps. Lines in an unknown format are still stored and searchable.
- **Extract:** source and destination IPs (IPv4 and IPv6, validated), port and username from free text, using context such as `from`, `SRC=`, `rhost=` and `->`.
- **Enrich:** local blocklists (any `.txt` file of IPs/CIDRs), free public feeds (Spamhaus DROP, Emerging Threats, CINS Army, abuse.ch Feodo), and optionally AbuseIPDB, with results cached in the database.
- **Detect:** correlation rules over sliding time windows: brute force, password spraying, a successful login after a brute force, and known-malicious IPs.
- **Search:** SQLite FTS5 full-text index plus field queries, CIDR ranges, number ranges and boolean logic, compiled to parameterized SQL.
- **Dashboard:** summary tiles, a timeline, top suspicious IPs, recent alerts, search and a detail view for each log. Light and dark themes, keyboard accessible, and a table view for every chart.

## Try it in your browser

Click **Open in GitHub Codespaces** above (you need a free GitHub account). GitHub starts a copy of the project in the cloud, adds an hour of simulated history, keeps live demo traffic flowing and opens the dashboard in a new tab. The first start takes a minute or two. If the tab doesn't open by itself, open the **Ports** tab and click the globe icon next to port 8000.

The codespace runs on your own free monthly Codespaces hours, stops by itself after 30 minutes without use, and can be deleted at [github.com/codespaces](https://github.com/codespaces).

## Run it on your own computer

Requires Python 3.11 or newer.

```powershell
cd Backend
python -m venv venv
.\venv\Scripts\Activate.ps1          # macOS / Linux: source venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app
```

Open **http://127.0.0.1:8000**. In a second terminal (same folder, venv activated), send it some logs:

```powershell
python log_generator.py --backfill 60    # an hour of simulated history, instantly
python log_generator.py                  # live traffic with attacks mixed in (Ctrl+C to stop)
python log_generator.py --demo           # a short scripted attack story that triggers every rule
```

The generator's attackers use the RFC 5737 documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), which never belong to real hosts.

### Sending real logs

The listener accepts syslog on **UDP port 5140** from any machine on your network.

- **Linux (rsyslog):** add `*.* @<siem-ip>:5140` to `/etc/rsyslog.conf` and restart rsyslog (a single `@` means UDP).
- **One test message:** `logger -n <siem-ip> -P 5140 -d "hello from $(hostname)"`
- **Windows:** the first time the server starts, Windows asks whether Python may use the network. Allow private networks only.

To accept logs from this computer only, set `SYSLOG_HOST=127.0.0.1` (see Configuration).

## Searching

Type words to search the whole log line, or narrow with fields:

| Query | Meaning |
|---|---|
| `failed password` | both words anywhere in the line (full-text, FTS5) |
| `"failed password"` · `fail*` | exact phrase · word prefix |
| `service:sshd` · `host:web*` | field equals (case-insensitive) · wildcards `*` and `?` |
| `src:203.0.113.0/24` | source IP inside a CIDR range (`ip:` matches source or destination) |
| `severity:<=3` · `port:[1 TO 1024]` | comparisons and ranges (syslog severity 0 is the worst) |
| `event:auth_failure AND NOT user:root` | `AND`, `OR`, `NOT` (or a leading `-`), parentheses |
| `malicious:true` · `intel:blocklist*` · `score:>=80` | threat-intel results |

Fields: `message`, `host`, `service`, `src`, `dst`, `ip`, `sender`, `user`, `port`, `event`, `severity`, `facility`, `malicious`, `score`, `intel`, `country`, `pid`, `parsed`. The dashboard's *Query syntax and fields* panel lists them with descriptions.

## Detection rules

| Alert | Fires when | Severity |
|---|---|---|
| Possible Brute Force | 5 or more failed logins from one IP within 5 minutes (once per window, not once per line) | High |
| Possible Password Spraying | one IP fails against 4 or more different accounts within 10 minutes | High |
| Possible Account Compromise | a successful login from an IP that triggered a brute-force alert in the last hour | Critical |
| Known Malicious IP | an IP in the log is on a blocklist or scores at least 50 on AbuseIPDB (once per IP per hour) | High |

Failed logins are recognized in sshd, PAM and common application formats (`Failed password`, `Invalid user`, `authentication failure`, …). Thresholds are configurable.

## Threat intelligence

- **Local blocklist:** `Backend/data/blocklists/local.txt` holds one IP or CIDR per line. Every `.txt` file in that folder is loaded, the file name becomes the feed name, and changes are picked up within 30 seconds without a restart.
- **Free public feeds:** `python update_feeds.py` downloads Spamhaus DROP, Emerging Threats compromised IPs, CINS Army and abuse.ch Feodo C2 (about 18,000 entries). Private ranges are filtered out so a feed can't flag your own network. Downloaded feeds are git-ignored; check each provider's terms before commercial use.
- **AbuseIPDB (optional):** get a free API key at [abuseipdb.com](https://www.abuseipdb.com/account/api), copy `Backend/.env.example` to `Backend/.env` and set `ABUSEIPDB_API_KEY`. Only public IPs are looked up, each answer is cached for 24 hours to save the daily quota, and lookups pause automatically on rate limits.

## Configuration

Set these in `Backend/.env` (copy `.env.example`) or as environment variables:

| Variable | Default | Purpose |
|---|---|---|
| `SYSLOG_HOST` / `SYSLOG_PORT` | `0.0.0.0` / `5140` | where the UDP listener binds |
| `SYSLOG_ALLOWED_SENDERS` | *(empty: accept all)* | comma-separated IPs/CIDRs allowed to send logs |
| `ABUSEIPDB_API_KEY` | *(empty: disabled)* | enables AbuseIPDB lookups |
| `ABUSEIPDB_MIN_SCORE` | `50` | score at which an IP counts as malicious |
| `BRUTE_FORCE_THRESHOLD` / `BRUTE_FORCE_WINDOW_MINUTES` | `5` / `5` | brute-force rule tuning |
| `DATABASE_PATH` | `Backend/siem.db` | SQLite database file |

## API

Interactive documentation is at **http://127.0.0.1:8000/docs**.

| Endpoint | Returns |
|---|---|
| `GET /api/logs?q=&since=24h&limit=&offset=` | search results, newest first (`since`: `15m`, `1h`, `24h`, `7d`, `all`) |
| `GET /api/logs/{id}` | one log with every parsed field and the alerts it raised |
| `GET /api/alerts?since=&severity=High,Critical` | alerts, newest first |
| `GET /api/stats?since=` | counts, timeline, top suspicious IPs, pipeline health |
| `GET /api/health` | listener status and counters (received, processed, dropped, failed) |

## Security design

A SIEM handles hostile input by definition, so the design assumes every log line was written by an attacker:

- **Spoofing:** syslog over UDP is unauthenticated, so the IP of the device that sent the packet is stored separately from the IPs mentioned inside the message, and `SYSLOG_ALLOWED_SENDERS` can restrict who may send.
- **Denial of service:** datagrams up to the maximum UDP size are read in full. Each message is processed in isolation, so one bad line can't stop ingestion, and a bounded queue drops (and counts) excess load instead of exhausting memory. Detection state is capped and expires, so a flood of fake IPs can't exhaust RAM either.
- **Injection:** search fields come from a whitelist and every value is a bound SQL parameter. Full-text terms are quoted, so FTS5 operators in the input do nothing. The tests include SQL-injection attempts.
- **Stored XSS through logs:** the dashboard only ever inserts log text as text, never HTML, and the page is served with a strict Content-Security-Policy.
- **Secrets and privacy:** API keys live in a git-ignored `.env` and are never logged. Private IPs are never sent to third-party services.

## Tests

```powershell
cd Backend
pip install -r requirements-dev.txt
pytest
```

85 tests cover the parsers (both RFCs, edge cases such as year rollover and malformed priorities), IOC extraction, every detection rule including memory limits, threat-intel lookups (with a fake AbuseIPDB), the query language including injection attempts, the API, and a real UDP round trip with oversized and non-UTF-8 packets.

## Project structure

```
Backend/
├── app/
│   ├── main.py            FastAPI app; starts the listener; security headers
│   ├── syslog_server.py   UDP receiver + worker thread + bounded queue
│   ├── pipeline.py        parse -> enrich -> detect -> store, for one message
│   ├── parser.py          RFC 3164 / RFC 5424 parsing, priority decoding
│   ├── extractor.py       IPs, port and username from message text
│   ├── enrichment.py      blocklists and cached AbuseIPDB lookups
│   ├── detection.py       event classification and correlation rules
│   ├── search.py          query language -> parameterized SQL
│   ├── routers.py         REST API
│   ├── models.py          tables: logs, alerts, ip_reputation
│   ├── database.py        SQLite engine, WAL mode, FTS5 index and triggers
│   └── static/            dashboard (HTML, CSS, JavaScript; no external libraries)
├── data/blocklists/       local.txt plus downloaded feeds
├── tests/                 pytest suite
├── log_generator.py       simulated traffic, attacks and history backfill
└── update_feeds.py        downloads free threat-intel feeds
```

## Limitations and next steps

- UDP only: TCP and TLS syslog (RFC 6587 / RFC 5425) would add reliable, encrypted transport.
- No login on the dashboard or API, so keep it on `127.0.0.1` (the default for `uvicorn`) or behind a reverse proxy with authentication.
- No retention policy yet; the database grows until you delete it.
- RFC 3164 timestamps carry no year or time zone, so the server's time zone is assumed.
