#!/usr/bin/env python3
"""Test a peer without changing default routes or the system resolver."""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import tempfile
import time

from network_config import client_profile, resolved_endpoint, write_file

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("endpoints", nargs="*", metavar="HOST:PORT", help="endpoints to try; defaults to the local WireGuard profile")
args = parser.parse_args()

if os.geteuid() != 0:
    raise SystemExit("Run with sudo.")
os.umask(0o077)
base = Path(__file__).resolve().parents[1]
private, public, profile_endpoint = client_profile(base)
endpoints = args.endpoints or [profile_endpoint]
tag = secrets.token_hex(4)
interface = "np-" + tag
namespace = "net-protect-probe-" + tag


def run(args, **kwargs):
    if args[0] in ("wg", "ping", "dig", "curl"):
        args = ["ip", "netns", "exec", namespace] + args
    return subprocess.run(args, text=True, capture_output=True, timeout=15, **kwargs)


def checked(args, **kwargs):
    result = run(args, **kwargs)
    if result.returncode:
        raise RuntimeError(" ".join(args[:4]) + ": " + result.stderr.strip())
    return result.stdout


result = {"tested_at": int(time.time()), "profile_endpoint": profile_endpoint,
          "peer_public_key": public, "endpoints": []}
created_link = False
checked(["ip", "netns", "add", namespace])
try:
    checked(["ip", "link", "add", "dev", interface, "type", "wireguard"])
    created_link = True
    # The encrypted socket retains the host namespace; all test routes stay isolated.
    checked(["ip", "link", "set", "dev", interface, "netns", namespace])
    created_link = False
    with tempfile.NamedTemporaryFile(mode="w", dir="/run", prefix="net-protect-probe-") as config:
        config.write(f"[Interface]\nPrivateKey = {private}\nFwMark = 51821\n")
        config.flush()
        checked(["wg", "setconf", interface, config.name])
    checked(["ip", "-n", namespace, "address", "add", "10.42.0.2/32", "dev", interface])
    checked(["ip", "-n", namespace, "link", "set", "dev", interface, "mtu", "1220", "up"])
    checked(["ip", "-n", namespace, "route", "add", "default", "dev", interface])
    for endpoint in endpoints:
        entry = {"endpoint": endpoint, "handshake": False}
        result["endpoints"].append(entry)
        try:
            transport, _ = resolved_endpoint(endpoint)
        except (OSError, ValueError) as error:
            entry["error"] = str(error)
            continue
        checked(["wg", "set", interface, "peer", public, "remove"])
        checked(["wg", "set", interface, "peer", public, "endpoint", transport,
                 "allowed-ips", "0.0.0.0/0", "persistent-keepalive", "5"])
        started = time.monotonic()
        print("Probing", endpoint, "without changing default routing...", flush=True)
        while time.monotonic() - started < 16:
            run(["ping", "-c", "1", "-W", "1", "10.42.0.1"])
            line = checked(["wg", "show", interface, "latest-handshakes"]).split()
            if len(line) > 1 and int(line[1]) > 0:
                entry["handshake"] = True
                break
            time.sleep(1)
        if entry["handshake"]:
            dns = run(["dig", "-r", "+time=4", "+tries=1", "@10.42.0.1", "example.com", "A"])
            entry["dns"] = dns.returncode == 0 and "status: NOERROR" in dns.stdout and "ANSWER: 0" not in dns.stdout
            trace = run(["curl", "-q", "-4", "--noproxy", "*", "--silent", "--show-error", "--fail", "--max-time", "10", "--resolve", "one.one.one.one:443:1.1.1.1", "https://one.one.one.one/cdn-cgi/trace"])
            match = re.search(r"(?m)^ip=(.+)$", trace.stdout)
            try:
                entry["egress_ipv4"] = str(ipaddress.IPv4Address(match.group(1))) if match else None
            except ValueError:
                entry["egress_ipv4"] = None
            entry["https_ok"] = trace.returncode == 0 and entry["egress_ipv4"] is not None
            if trace.returncode:
                entry["https_error"] = trace.stderr.strip()
            entry["transfer"] = checked(["wg", "show", interface, "transfer"]).split()[1:]
            if entry["dns"] and entry["https_ok"]:
                result["selected_endpoint"] = endpoint
                break
        print(json.dumps(entry), flush=True)
finally:
    try:
        if created_link:
            checked(["ip", "link", "delete", interface])
    finally:
        checked(["ip", "netns", "delete", namespace])
write_file(base / "probe-result.json", json.dumps(result, indent=2) + "\n", 0o600)
print(json.dumps(result, indent=2))
if "selected_endpoint" not in result:
    raise SystemExit(1)
