#!/usr/bin/env python3
"""Fetch the VPN Gate CSV from known daily mirror sites, falling back to the official API.

Mirror URLs were taken from the user's VPN Gate Daily Mirror emails. The mirrors
serve the same public node-list API under /api/iphone/. Every response is treated
as untrusted input and is subsequently parsed/sanitized by build_clash.py.
"""
import argparse
import csv
import io
import os
import sys
import urllib.request

# Recent mirror endpoints observed in the connected Outlook mailbox.
# They are sources for the live node table, not VPN exit nodes themselves.
MIRROR_BASES = [
    "http://133.218.25.217:40788/",   # Japan mirror, 2026-07-29
    "http://60.97.32.246:43741/",    # Japan mirror, 2026-07-28
    "http://222.9.110.204:61743/",   # Japan mirror, 2026-07-28
    "http://219.211.204.123:8841/",  # Japan mirror, 2026-07-27
    "http://170.205.30.86:36125/",   # US mirror, 2026-06-25
    "http://23.243.156.176:6992/",   # US mirror, 2026-05-02
    "http://135.26.163.4:47047/",    # US mirror, 2026-02-23
    "http://23.137.255.72:29487/",   # US mirror, 2026-01-22
    "https://www.vpngate.net/",
]

def valid_csv(raw):
    raw = raw.lstrip("\ufeff")
    lines = [line[1:] if line.startswith("#") else line
             for line in raw.splitlines() if line and not line.startswith("*")]
    if not lines:
        return False
    try:
        reader = csv.DictReader(io.StringIO("\n".join(lines)))
        required = {"CountryShort", "IP", "OpenVPN_ConfigData_Base64"}
        if not required.issubset(set(reader.fieldnames or [])):
            return False
        return any(row.get("CountryShort") and row.get("IP")
                   and row.get("OpenVPN_ConfigData_Base64") for row in reader)
    except Exception:
        return False

def fetch(url):
    req = urllib.request.Request(
        url, headers={"User-Agent": "vpngate-mirror-refresh/1.0",
                      "Accept": "text/csv,text/plain,*/*"})
    with urllib.request.urlopen(req, timeout=12) as response:
        raw = response.read(15 * 1024 * 1024 + 1)
    if len(raw) > 15 * 1024 * 1024:
        raise ValueError("response too large")
    text = raw.decode("utf-8", "replace")
    if not valid_csv(text):
        raise ValueError("response is not a VPN Gate node CSV")
    return text

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    urls = [base.rstrip("/") + "/api/iphone/" for base in MIRROR_BASES]
    for url in urls:
        try:
            raw = fetch(url)
            tmp = args.out + ".tmp"
            with open(tmp, "w", encoding="utf-8") as handle:
                handle.write(raw)
            os.replace(tmp, args.out)
            print("VPN Gate CSV source: " + url.split("/api/")[0])
            return 0
        except Exception as exc:
            print("Mirror unavailable or invalid (%s): %s" %
                  (url.split("/api/")[0], type(exc).__name__), file=sys.stderr)
    print("ERROR: no mirror or official API returned a valid node CSV; "
          "existing subscription will be left unchanged", file=sys.stderr)
    return 1

if __name__ == "__main__":
    sys.exit(main())
