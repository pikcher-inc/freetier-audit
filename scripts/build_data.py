#!/usr/bin/env python3
"""Fetch public blocklists and write data/blocklists.js for the browser.

Sources (official provider feeds or public-domain lists only):
  disposable domains  - disposable-email-domains (CC0)
  cloud / datacenter  - AWS, Google Cloud, Oracle Cloud, DigitalOcean, Linode/Akamai, Vultr
  tor exit nodes      - check.torproject.org
Run: python3 scripts/build_data.py
"""
import csv
import io
import ipaddress
import json
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "data" / "blocklists.js"
UA = {"User-Agent": "freetier-audit-data-builder/1.0"}


def fetch(url: str) -> str:
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.read().decode("utf-8", "replace")


def parse_net(s: str):
    s = s.strip()
    if not s or s.startswith("#"):
        return None
    try:
        return ipaddress.ip_network(s, strict=False)
    except ValueError:
        return None


def aws():
    d = json.loads(fetch("https://ip-ranges.amazonaws.com/ip-ranges.json"))
    return [p["ip_prefix"] for p in d["prefixes"]] + [p["ipv6_prefix"] for p in d["ipv6_prefixes"]]


def gcp():
    d = json.loads(fetch("https://www.gstatic.com/ipranges/cloud.json"))
    return [p.get("ipv4Prefix") or p.get("ipv6Prefix") for p in d["prefixes"]]


def oracle():
    d = json.loads(fetch("https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json"))
    return [c["cidr"] for r in d["regions"] for c in r["cidrs"]]


def geofeed(url):
    rows = csv.reader(io.StringIO(fetch(url)))
    return [row[0] for row in rows if row and not row[0].startswith("#")]


def plain(url):
    return [line.split()[0] for line in fetch(url).splitlines() if line.strip() and not line.startswith("#")]


DC_SOURCES = {
    "AWS": aws,
    "Google Cloud": gcp,
    "Oracle Cloud": oracle,
    "DigitalOcean": lambda: geofeed("https://digitalocean.com/geo/google.csv"),
    "Linode/Akamai": lambda: geofeed("https://geoip.linode.com/"),
    "Vultr": lambda: plain("https://geofeed.constant.com/?text"),
}


def to_ranges(nets, label_idx):
    out4, out6 = [], []
    for n in nets:
        start, end = int(n.network_address), int(n.broadcast_address)
        (out4 if n.version == 4 else out6).append((start, end, label_idx))
    return out4, out6


def merge(ranges):
    ranges.sort()
    merged = []
    for s, e, l in ranges:
        if merged and s <= merged[-1][1] + 1 and merged[-1][2] == l:
            if e > merged[-1][1]:
                merged[-1][1] = e
        elif merged and s <= merged[-1][1]:
            continue  # overlap with another provider: keep the first label
        else:
            merged.append([s, e, l])
    return merged


def main():
    labels, all4, all6, report = [], [], [], {}
    for name, fn in DC_SOURCES.items():
        try:
            nets = [n for n in (parse_net(x) for x in fn() if x) if n]
        except Exception as exc:  # keep building with the other sources
            print(f"WARN {name}: {exc}", file=sys.stderr)
            continue
        labels.append(name)
        r4, r6 = to_ranges(nets, len(labels) - 1)
        all4 += r4
        all6 += r6
        report[name] = len(nets)

    try:
        tor = sorted({str(ipaddress.ip_address(x)) for x in plain("https://check.torproject.org/torbulkexitlist")})
    except Exception as exc:
        print(f"WARN tor: {exc}", file=sys.stderr)
        tor = []

    disposable = sorted({
        d.strip().lower() for d in fetch(
            "https://raw.githubusercontent.com/disposable-email-domains/disposable-email-domains/main/disposable_email_blocklist.conf"
        ).splitlines() if d.strip() and not d.startswith("#")
    })

    m4, m6 = merge(all4), merge(all6)
    if len(m4) < 1000 or len(disposable) < 1000:
        sys.exit("Refusing to write: sources returned too little data")

    payload = {
        "built": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
        "dcLabels": labels,
        # flat [start, end, label, start, end, label, ...]
        "dc4": [v for r in m4 for v in r],
        # IPv6 as hex strings, parsed to BigInt in the browser
        "dc6": [v for s, e, l in m6 for v in (format(s, "x"), format(e, "x"), l)],
        "tor": tor,
        "disposable": disposable,
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text("window.FTA_DATA=" + json.dumps(payload, separators=(",", ":")) + ";\n")
    print(json.dumps({"sources": report, "v4_ranges": len(m4), "v6_ranges": len(m6),
                      "tor": len(tor), "disposable": len(disposable),
                      "bytes": OUT.stat().st_size}, indent=1))


if __name__ == "__main__":
    main()
