#!/usr/bin/env python3
"""Read the live official VPN Gate HTML table and emit IPs with all four services.

This intentionally scrapes https://www.vpngate.net/cn/ (not a mirror or API).
A row qualifies only when its own row contains links for SSL-VPN, L2TP/IPsec,
OpenVPN profile, and MS-SSTP. The OpenVPN CSV is joined by IP afterwards to
obtain the actual OpenVPN profile used by the Clash subscription.
"""
import argparse, json, re, sys, urllib.request
from bs4 import BeautifulSoup

URL = "https://www.vpngate.net/cn/"
IP_RE = re.compile(r"(?<![0-9])(?:[0-9]{1,3}\\.){3}[0-9]{1,3}(?![0-9])")
COUNTRY_NAMES = {"JP": ("Japan", "日本"), "US": ("United States", "美国")}

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--country", required=True, choices=["JP", "US"])
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    req = urllib.request.Request(URL, headers={
        "User-Agent": "Mozilla/5.0 (compatible; vpngate-live-table/1.0)",
        "Accept": "text/html,application/xhtml+xml"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        html = resp.read(20 * 1024 * 1024 + 1)
    if len(html) > 20 * 1024 * 1024:
        raise SystemExit("official HTML page exceeds size limit")
    soup = BeautifulSoup(html, "html.parser")
    wanted = COUNTRY_NAMES[args.country]
    found = set()
    inspected = 0
    for tr in soup.find_all("tr"):
        cells = tr.find_all(["td", "th"], recursive=False)
        if not cells:
            continue
        text = " ".join(tr.stripped_strings)
        ips = IP_RE.findall(text)
        if not ips:
            continue
        inspected += 1
        # Use only links inside this server's own row, not page-wide headers.
        link_text = " ".join(a.get_text(" ", strip=True) for a in tr.find_all("a"))
        normalized = link_text.casefold()
        country_text = cells[0].get_text(" ", strip=True) if cells else ""
        if not any(x.casefold() in country_text.casefold() for x in wanted):
            continue
        required = ("ssl-vpn", "l2tp/ipsec", "openvpn", "ms-sstp")
        if all(token in normalized for token in required):
            found.add(ips[0])
    if inspected == 0:
        raise SystemExit("official page parsed no server rows; refusing to publish")
    if not found:
        raise SystemExit("no %s rows on official HTML page support all four VPN services; refusing to publish" % args.country)
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(sorted(found), f)
    print("Official HTML source: %s; country=%s; rows_inspected=%d; all_four_protocol_ips=%d" %
          (URL, args.country, inspected, len(found)))
    print("Qualified IPs: " + ", ".join(sorted(found)))

if __name__ == "__main__":
    main()
