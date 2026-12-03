#!/usr/bin/env python3
"""Test a peer without changing default routes or the system resolver."""
import argparse
import configparser
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("endpoints", nargs="*", metavar="HOST:PORT", help="endpoints to try; defaults to the local WireGuard profile")
args = parser.parse_args()

if os.geteuid() != 0:
    raise SystemExit("Run with sudo.")
os.umask(0o077)
base = Path(__file__).resolve().parents[1]
wireguard = configparser.ConfigParser(interpolation=None)
try:
    with (base / "client/net-protect.conf").open() as config:
        wireguard.read_file(config)
    private = wireguard["Interface"]["PrivateKey"]
    endpoints = args.endpoints or [wireguard["Peer"]["Endpoint"]]
    public = (base / "client/server-public.key").read_text().strip()
except (OSError, configparser.Error, KeyError):
    raise SystemExit("Provide client/net-protect.conf and client/server-public.key before probing WireGuard.")

interface = "np-probe"
namespace = "net-protect-probe"
if (Path("/sys/class/net") / interface).exists():
    raise SystemExit("Probe interface already exists; inspect it first.")


def run(args, **kwargs):
    if args[0] in ("wg", "ping", "dig", "curl"):
        args = ["ip", "netns", "exec", namespace] + args
    return subprocess.run(args, text=True, capture_output=True, timeout=15, **kwargs)


def checked(args, **kwargs):
    result = run(args, **kwargs)
    if result.returncode:
        raise RuntimeError(" ".join(args[:4]) + ": " + result.stderr.strip())
    return result.stdout


result = {"tested_at": int(time.time()), "endpoints": []}
try:
    checked(["ip", "netns", "add", namespace])
    checked(["ip", "link", "add", "dev", interface, "type", "wireguard"])
    # The encrypted socket retains the host namespace; all test routes stay isolated.
    checked(["ip", "link", "set", "dev", interface, "netns", namespace])
    with tempfile.NamedTemporaryFile(mode="w", dir="/run", prefix="net-protect-probe-", delete=True) as config:
        config.write(f"[Interface]\nPrivateKey = {private}\nFwMark = 51821\n[Peer]\nPublicKey = {public}\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 5\n")
        config.flush()
        checked(["wg", "setconf", interface, config.name])
    checked(["ip", "-n", namespace, "address", "add", "10.42.0.2/32", "dev", interface])
    checked(["ip", "-n", namespace, "link", "set", "dev", interface, "mtu", "1220", "up"])
    checked(["ip", "-n", namespace, "route", "add", "default", "dev", interface])
    for endpoint in endpoints:
        checked(["wg", "set", interface, "peer", public, "endpoint", endpoint])
        entry = {"endpoint": endpoint, "handshake": False}
        started = time.time()
        print("Probing", endpoint, "without changing default routing...", flush=True)
        while time.time() - started < 16:
            run(["ping", "-c", "1", "-W", "1", "10.42.0.1"])
            line = checked(["wg", "show", interface, "latest-handshakes"]).split()
            if len(line) > 1 and int(line[1]) >= started - 1:
                entry["handshake"] = True
                break
            time.sleep(1)
        if entry["handshake"]:
            dns = run(["dig", "+time=4", "+tries=1", "@10.42.0.1", "example.com", "A"])
            entry["dns"] = "status: NOERROR" in dns.stdout and "ANSWER: 0" not in dns.stdout
            trace = run(["curl", "-4", "--silent", "--show-error", "--fail", "--max-time", "10", "--resolve", "one.one.one.one:443:1.1.1.1", "https://one.one.one.one/cdn-cgi/trace"])
            match = re.search(r"(?m)^ip=(.+)$", trace.stdout)
            entry["egress_ipv4"] = match.group(1) if match else None
            entry["https_ok"] = trace.returncode == 0 and bool(match)
            if trace.returncode:
                entry["https_error"] = trace.stderr.strip()
            entry["transfer"] = checked(["wg", "show", interface, "transfer"]).split()[1:]
            result["endpoints"].append(entry)
            if entry["dns"] and entry["https_ok"]:
                result["selected_endpoint"] = endpoint
                break
        else:
            result["endpoints"].append(entry)
        print(json.dumps(entry), flush=True)
finally:
    run(["ip", "netns", "delete", namespace])
    (base / "probe-result.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))
if "selected_endpoint" not in result:
    raise SystemExit(1)
