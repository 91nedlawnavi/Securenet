#!/usr/bin/env python3
"""Authorized live checks for Net-Protect modes (stealth, tor, and vpn),
with a systemd rollback watchdog and automatic recovery on failure.
"""
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

if os.geteuid() != 0:
    raise SystemExit("Run with sudo.")
CHECKOUT = Path(__file__).resolve().parents[1]
RESULT = CHECKOUT / "validation-result.json"
unit = "net-protect-validation-" + str(int(time.time()))
mode_arg = sys.argv[1] if len(sys.argv) > 1 else "tor"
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
    return run(["curl", "-4", "--fail", "--silent", "--show-error", "--max-time", timeout, *extra, "--resolve", "one.one.one.one:443:1.1.1.1", "https://one.one.one.one/cdn-cgi/trace"], int(timeout) + 3)


subprocess.run(["systemd-run", "--unit=" + unit, "--on-active=120s", "/usr/local/bin/securenet", "stealth"], check=True)
try:
    if mode_arg in ("tor", "burner", "ghost"):
        act = run([str(CHECKOUT / "securenet"), "tor"], 65)
        print(act.stdout + act.stderr, flush=True)
        check("Mode 3 (Tor Burner) activation and bootstrap", act.returncode == 0)
        dns_lines = run(["nmcli", "-g", "IP4.DNS", "device", "show", "wlan0"]).stdout.splitlines()
        dns_server = dns_lines[0] if dns_lines else "1.1.1.1"
        capture = subprocess.Popen(
            ["tcpdump", "-nn", "-l", "-i", "wlan0", "udp port 53 or tcp port 853 or icmp or ip6"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        time.sleep(0.5)
        check("packet capture is running on wlan0", capture.poll() is None)
        before = blocked_count("blocked_output")
        icmp_bypass = run(["ping", "-4", "-c", "1", "-W", "2", "1.1.1.1"], 4)
        check("direct ICMP bypass blocked by Tor guard", icmp_bypass.returncode != 0)
        udp_bypass = run(["curl", "-4", "--http3-only", "--max-time", "3", "https://1.1.1.1"], 5)
        check("direct UDP/QUIC bypass blocked by Tor guard", udp_bypass.returncode != 0)
        check("guard recorded blocked non-Tor outbound attempts", blocked_count("blocked_output") > before)
        dns_res = run(["dig", "+time=5", "+tries=2", "@" + dns_server, "check.torproject.org", "A"], 12)
        check("DNS query transparently redirected through Tor DNSPort", dns_res.returncode == 0 and "status: NOERROR" in dns_res.stdout)
        tor_ip = run(["curl", "-4", "--fail", "--silent", "--show-error", "--max-time", "20", "https://check.torproject.org/api/ip"], 25)
        tor_data = json.loads(tor_ip.stdout) if tor_ip.returncode == 0 else {}
        results["tor_exit"] = tor_data
        check("HTTPS transparently routed through Tor exit node", bool(tor_data.get("IsTor")))
        capture.send_signal(signal.SIGINT)
        packets, diagnostic = capture.communicate(timeout=5)
        capture = None
        results["physical_test_capture"] = {
            "matching_packets": len([line for line in packets.splitlines() if line.strip()]),
            "diagnostic": diagnostic.strip(),
        }
        check("zero plaintext DNS/DoT/ICMP/IPv6 leaked on wlan0 during Tor session", not packets.strip())
        run([str(CHECKOUT / "securenet"), "stealth"], 30)
        check("switching to Mode 1 (stealth) restores fast raw internet with inbound shield", run([str(CHECKOUT / "securenet"), "test"], 25).returncode == 0)
    elif mode_arg == "vpn":
        act = run([str(CHECKOUT / "securenet"), "on"], 65)
        print(act.stdout + act.stderr, flush=True)
        check("Mode 2 (Homelab VPN) activation and end-to-end checks", act.returncode == 0)
        dns_lines = run(["nmcli", "-g", "IP4.DNS", "device", "show", "wlan0"]).stdout.splitlines()
        dns_server = dns_lines[0] if dns_lines else "1.1.1.1"
        before = blocked_count("blocked_output")
        direct_dns = run(["dig", "+time=1", "+tries=1", "@" + dns_server, "example.com", "A"], 4)
        check("physical-network DNS bypass blocked", direct_dns.returncode != 0)
        direct_https = trace(["--interface", "wlan0"], "3")
        check("forced physical IPv4 HTTPS bypass blocked", direct_https.returncode != 0)
        check("guard recorded both blocked attempts", blocked_count("blocked_output") >= before + 2)
    else:
        act = run([str(CHECKOUT / "securenet"), "stealth"], 35)
        print(act.stdout + act.stderr, flush=True)
        check("Mode 1 (Wi-Fi Stealth) activation and verification", act.returncode == 0 and run([str(CHECKOUT / "securenet"), "test"], 25).returncode == 0)
    results["success"] = True
except Exception as error:
    results["success"] = False
    results["error"] = str(error)
    print("Validation failed:", error, flush=True)
    run([str(CHECKOUT / "securenet"), "stealth"], 25)
finally:
    if capture is not None:
        capture.terminate()
        capture.communicate(timeout=5)
    run(["systemctl", "stop", unit + ".timer"])
    results["finished"] = datetime.now(timezone.utc).isoformat()
    RESULT.write_text(json.dumps(results, indent=2) + "\n")
    os.chown(RESULT, int(os.environ.get("SUDO_UID", "1000")), int(os.environ.get("SUDO_GID", "1000")))
    RESULT.chmod(0o600)
    print("Results:", RESULT, flush=True)
raise SystemExit(0 if results.get("success") else 1)
