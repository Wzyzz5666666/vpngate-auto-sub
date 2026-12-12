#!/usr/bin/env python3
"""Create direct and Cloudflare-Worker-fronted Mihomo subscriptions from build_clash.py output."""
import argparse
import os
import uuid
import yaml


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", required=True)
    ap.add_argument("--output-dir", required=True)
    ap.add_argument("--front-host", required=True)
    ap.add_argument("--front-uuid", required=True)
    ap.add_argument("--ws-path", default="/ws")
    args = ap.parse_args()

    front_uuid = str(uuid.UUID(args.front_uuid))
    with open(args.input, "r", encoding="utf-8") as f:
        direct = yaml.safe_load(f)
    if not isinstance(direct, dict) or not isinstance(direct.get("proxies"), list):
        raise SystemExit("Invalid source Mihomo YAML: missing proxies list")

    openvpn_nodes = [p for p in direct["proxies"] if p.get("type") == "openvpn"]
    if not openvpn_nodes:
        raise SystemExit("No Japanese OpenVPN nodes in source config")
    bad = [p.get("name", "<unnamed>") for p in openvpn_nodes if str(p.get("proto", "")).lower() != "tcp"]
    if bad:
        raise SystemExit("Worker front only supports TCP; refusing UDP/non-TCP nodes")

    front = yaml.safe_load(yaml.safe_dump(direct, allow_unicode=True, sort_keys=False))
    front_node = {
        "name": "FRONT",
        "type": "vless",
        "server": args.front_host,
        "port": 443,
        "uuid": front_uuid,
        "tls": True,
        "servername": args.front_host,
        "network": "ws",
        "udp": False,
        "ws-opts": {"path": args.ws_path, "headers": {"Host": args.front_host}},
    }
    front["proxies"].insert(0, front_node)
    for proxy in front["proxies"]:
        if proxy.get("type") == "openvpn":
            proxy["dialer-proxy"] = "FRONT"

    os.makedirs(args.output_dir, exist_ok=True)
    for name, config in (("direct.yaml", direct), ("front.yaml", front)):
        path = os.path.join(args.output_dir, name)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            yaml.safe_dump(config, f, allow_unicode=True, sort_keys=False, width=120)
        os.replace(tmp, path)
    print("Built direct and Worker-fronted subscriptions; OpenVPN TCP nodes:", len(openvpn_nodes))


if __name__ == "__main__":
    main()
