"""Download free public threat-intel IP feeds into data/blocklists/ (no API key needed).

Run from the Backend folder:  python update_feeds.py
The running SIEM notices the new files within about 30 seconds; no restart needed.
Please don't run it more than a few times a day: the feeds are free services.
"""
import ipaddress
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

import requests

from app import config

FEEDS = {
    "spamhaus_drop": "https://www.spamhaus.org/drop/drop.txt",  # hijacked / criminal netblocks
    "et_compromised": "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
    "cins_badguys": "https://cinsscore.com/list/ci-badguys.txt",  # IPs caught attacking honeypots
    "feodo_c2": "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt",  # botnet C2
}


def clean_entries(text: str) -> list[str]:
    """Valid, public IPs / CIDRs only: a feed listing a private range would flag your own network."""
    entries = []
    for line in text.splitlines():
        entry = re.split(r"[#;]", line, maxsplit=1)[0].strip()
        if not entry:
            continue
        try:
            network = ipaddress.ip_network(entry.split()[0], strict=False)
        except ValueError:
            continue
        if network.is_global:
            entries.append(str(network) if network.num_addresses > 1 else str(network.network_address))
    return entries


def update(name: str, url: str, folder: Path) -> bool:
    try:
        response = requests.get(url, timeout=30, headers={"User-Agent": "siem-simulator-feed-updater"})
        response.raise_for_status()
    except requests.RequestException as exc:
        print(f"  {name}: download failed ({exc}); keeping the previous copy")
        return False
    entries = clean_entries(response.text)
    target = folder / f"{name}.txt"
    temporary = target.with_suffix(".tmp")  # write then rename, so the SIEM never reads half a file
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    temporary.write_text(f"# {name}: {url}\n# downloaded {stamp}, {len(entries)} entries\n"
                         + "\n".join(entries) + "\n", encoding="utf-8")
    temporary.replace(target)
    print(f"  {name}: {len(entries)} entries")
    return True


def main() -> int:
    folder = config.BLOCKLIST_DIR
    folder.mkdir(parents=True, exist_ok=True)
    print(f"Updating threat feeds in {folder}")
    results = [update(name, url, folder) for name, url in FEEDS.items()]
    return 0 if any(results) else 1


if __name__ == "__main__":
    sys.exit(main())
