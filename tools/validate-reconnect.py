#!/usr/bin/env python3
"""Perform the user-approved Wi-Fi reconnect, keeping recovery independent."""
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess
import time

from network_config import write_file

if os.geteuid() != 0:
    raise SystemExit("Run with sudo.")
result = {"started": datetime.now(timezone.utc).isoformat(), "success": False}
unit = "net-protect-reconnect-rollback-" + str(int(time.time()))
output = Path(__file__).resolve().parents[1] / "reconnect-result.json"


def run(args, timeout=20):
    return subprocess.run(args, capture_output=True, text=True, timeout=timeout)


guard = "/usr/local/sbin/net-protect-guard"
if run([guard, "mode"]).stdout.strip() != "vpn":
    raise SystemExit("Activate Mode 2 before running the reconnect test.")
profiles = run(["nmcli", "-t", "-f", "UUID,TYPE,DEVICE", "connection", "show", "--active"])
wifi = [row.split(":", 2) for row in profiles.stdout.splitlines() if ":802-11-wireless:" in row]
if not wifi:
    raise SystemExit("No active Wi-Fi profile to reconnect.")
routes = json.loads(run(["ip", "-j", "-4", "route", "show", "table", "main", "default"]).stdout)
uplink = min(routes, key=lambda route: route.get("metric", 0), default={}).get("dev")
connection, _, device = next((profile for profile in wifi if profile[2] == uplink), wifi[0])
result["wifi_uuid"] = connection
result["resolver_symlink_before"] = str(Path("/etc/resolv.conf").readlink())
reconnect = ["nmcli", "--wait", "30", "connection", "up", "uuid", connection, "ifname", device]
subprocess.run(["systemd-run", "--unit=" + unit, "--on-active=150s", *reconnect], check=True)
wifi_restored = False
try:
    print(f"Reconnecting {device} while the VPN guard is armed...", flush=True)
    down = run(["nmcli", "--wait", "10", "device", "disconnect", device], 15)
    if down.returncode:
        raise RuntimeError(down.stderr.strip())
    time.sleep(1)
    up = run(reconnect, 35)
    if up.returncode:
        raise RuntimeError(up.stderr.strip())
    wifi_restored = True
    print("Wi-Fi reconnected; waiting for the encrypted path to resume...", flush=True)
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        check = run(["/usr/local/bin/securenet", "test"], 45)
        if check.returncode == 0 and run([guard, "mode"]).stdout.strip() == "vpn":
            result["verification"] = check.stdout
            print(check.stdout, flush=True)
            result["success"] = True
            break
        time.sleep(2)
    if not result["success"]:
        raise RuntimeError("VPN path did not resume within the reconnect test window.")
    result["resolver_symlink_after"] = str(Path("/etc/resolv.conf").readlink())
    result["resolver_after"] = Path("/etc/resolv.conf").read_text()
    if result["resolver_symlink_after"] != "/run/NetworkManager/resolv.conf":
        raise RuntimeError("Resolver symlink changed unexpectedly.")
except (Exception, KeyboardInterrupt) as error:
    result["success"] = False
    result["error"] = str(error)
    print("Reconnect check failed:", error, flush=True)
    # Recover the Wi-Fi underlay while keeping the VPN guard in place.
    if not wifi_restored:
        try:
            recovered = run(reconnect, 35)
            wifi_restored = recovered.returncode == 0
            if not wifi_restored:
                result["recovery_error"] = recovered.stderr.strip()
        except (OSError, subprocess.SubprocessError) as recovery_error:
            result["recovery_error"] = str(recovery_error)
finally:
    if wifi_restored:
        stopped = run(["systemctl", "stop", unit + ".timer"])
        if stopped.returncode:
            result.update(success=False, recovery_error=stopped.stderr.strip())
    result["finished"] = datetime.now(timezone.utc).isoformat()
    write_file(output, json.dumps(result, indent=2) + "\n", 0o600)
    os.chown(output, int(os.environ.get("SUDO_UID", os.getuid())), int(os.environ.get("SUDO_GID", os.getgid())))
    print("Results:", output, flush=True)
raise SystemExit(0 if result["success"] else 1)
