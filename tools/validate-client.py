#!/usr/bin/env python3
"""Authorized live checks for Net-Protect modes (stealth, tor, and vpn),
with a systemd rollback watchdog and automatic recovery on failure.
"""
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import time

from network_config import write_file

if os.geteuid() != 0:
    raise SystemExit("Run with sudo.")
CHECKOUT = Path(__file__).resolve().parents[1]
RESULT = CHECKOUT / "validation-result.json"
unit = "net-protect-validation-" + str(int(time.time()))
mode_arg = sys.argv[1] if len(sys.argv) > 1 else "tor"
if len(sys.argv) > 2 or mode_arg not in ("tor", "burner", "ghost", "vpn", "stealth"):
    raise SystemExit("Usage: validate-client.py [tor|vpn|stealth]")
client = "/usr/local/bin/securenet"
guard = "/usr/local/sbin/net-protect-guard"
results = {"started": datetime.now(timezone.utc).isoformat(), "mode": mode_arg, "checks": {}}
capture = None


def run(args, timeout=25):
    return subprocess.run(args, text=True, capture_output=True, timeout=timeout)


def check(label, success):
    results["checks"][label] = bool(success)
    print(("PASS: " if success else "FAIL: ") + label, flush=True)
    if not success:
        raise RuntimeError(label)


def blocked_count(counter_name="blocked_output"):
    output = run(["nft", "-j", "list", "counter", "inet", "net_protect_client", counter_name])
    if output.returncode != 0:
        return 0
    return next((entry["counter"]["packets"] for entry in json.loads(output.stdout)["nftables"] if "counter" in entry), 0)


def trace(extra=(), timeout="10"):
    return run(["curl", "-q", "-4", "--noproxy", "*", "--fail", "--silent", "--show-error", "--max-time", timeout, *extra, "--resolve", "one.one.one.one:443:1.1.1.1", "https://one.one.one.one/cdn-cgi/trace"], int(timeout) + 3)


current = run([guard, "mode"])
original = current.stdout.strip()
if original not in ("off", "stealth", "vpn", "tor") or (current.returncode and original != "off"):
    raise SystemExit("Could not determine the original guard mode.")
routes = json.loads(run(["ip", "-j", "-4", "route", "show", "table", "main", "default"]).stdout)
uplinks = [r for r in routes if r.get("dev") not in (None, "net-protect", "tailscale0")]
if not uplinks:
    raise SystemExit("No IPv4 uplink available for the live validation.")
uplink = min(uplinks, key=lambda route: route.get("metric", 0))["dev"]
subprocess.run(["systemd-run", "--unit=" + unit, "--on-active=10min", client, original], check=True)
try:
    if mode_arg in ("tor", "burner", "ghost"):
        act = run([client, "tor"], 240)
        print(act.stdout + act.stderr, flush=True)
        check("Mode 3 activation and verified Tor exit", act.returncode == 0)
        capture = subprocess.Popen(
            ["tcpdump", "-nn", "-l", "-Q", "out", "-i", uplink, "udp port 53 or tcp port 853 or icmp or ip6"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        time.sleep(0.5)
        check(f"outbound packet capture is running on {uplink}", capture.poll() is None)
        verified = run([client, "test"], 90)
        print(verified.stdout + verified.stderr, flush=True)
        check("Tor DNS, blocked ICMP/UDP and transparent HTTPS pass during capture", verified.returncode == 0)
        capture.send_signal(signal.SIGINT)
        packets, diagnostic = capture.communicate(timeout=5)
        capture = None
        results["physical_test_capture"] = {
            "matching_packets": len([line for line in packets.splitlines() if line.strip()]),
            "diagnostic": diagnostic.strip(),
        }
        check("no matching outbound DNS, ICMP or IPv6 on the uplink", not packets.strip())
        switch = run([client, "stealth"], 90)
        check("Mode 1 restores direct internet with inbound filtering",
              switch.returncode == 0 and run([client, "test"], 45).returncode == 0)
    elif mode_arg == "vpn":
        act = run([client, "on"], 150)
        print(act.stdout + act.stderr, flush=True)
        check("Mode 2 (Homelab VPN) activation and end-to-end checks", act.returncode == 0)
        before = blocked_count()
        # Bind to the physical device so the test cannot quietly use WireGuard.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as dns_socket:
            dns_socket.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, uplink.encode() + b"\0")
            try:
                dns_socket.sendto(b"test", ("192.0.2.1", 53))
            except PermissionError:
                pass
        after_dns = blocked_count()
        check("physical-network DNS blocked by the guard", after_dns > before)
        direct_https = trace(["--interface", uplink], "3")
        check("physical HTTPS blocked by the guard", direct_https.returncode != 0 and blocked_count() > after_dns)
    else:
        act = run([client, "stealth"], 90)
        print(act.stdout + act.stderr, flush=True)
        check("Mode 1 (Wi-Fi Stealth) activation and verification", act.returncode == 0 and run([client, "test"], 45).returncode == 0)
    results["success"] = True
except Exception as error:
    results["success"] = False
    results["error"] = str(error)
    print("Validation failed:", error, flush=True)
finally:
    if capture is not None:
        capture.terminate()
        capture.communicate(timeout=5)
    try:
        restore = run([client, original], 240)
        if restore.returncode:
            raise RuntimeError(restore.stderr.strip() or "restore failed")
        subprocess.run(["systemctl", "stop", unit + ".timer"], check=True)
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        results["success"] = False
        results["recovery_error"] = str(error)
        print(f"Could not restore {original}. Recovery timer {unit}.timer is still scheduled.", file=sys.stderr)
    results["finished"] = datetime.now(timezone.utc).isoformat()
    write_file(RESULT, json.dumps(results, indent=2) + "\n", 0o600)
    os.chown(RESULT, int(os.environ.get("SUDO_UID", os.getuid())), int(os.environ.get("SUDO_GID", os.getgid())))
    print("Results:", RESULT, flush=True)
raise SystemExit(0 if results.get("success") else 1)
