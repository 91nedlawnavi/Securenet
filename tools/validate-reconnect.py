#!/usr/bin/env python3
"""Perform the user-approved Wi-Fi reconnect, keeping recovery independent."""
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess
import time

if os.geteuid() != 0:
    raise SystemExit("Run with sudo.")
result = {"started": datetime.now(timezone.utc).isoformat(), "success": False}
unit = "net-protect-reconnect-rollback-" + str(int(time.time()))
output = Path(__file__).resolve().parents[1] / "reconnect-result.json"


def run(args, timeout=20):
    return subprocess.run(args, capture_output=True, text=True, timeout=timeout)


connection = run(["nmcli", "-g", "GENERAL.CON-UUID", "device", "show", "wlan0"]).stdout.strip()
if not connection or connection == "--":
    raise SystemExit("No current Wi-Fi profile; refusing to guess.")
result["wifi_uuid"] = connection
result["resolver_symlink_before"] = str(Path("/etc/resolv.conf").readlink())
subprocess.run(["systemd-run", "--unit=" + unit, "--on-active=90s", "/usr/local/bin/securenet", "off"], check=True)
try:
    if run(["/usr/local/sbin/net-protect-guard", "status"]).returncode:
        raise RuntimeError("VPN guard must be armed before reconnect testing.")
    print("Disconnecting and reconnecting the current Wi-Fi profile...", flush=True)
    down = run(["nmcli", "--wait", "10", "connection", "down", connection], 15)
    if down.returncode:
        raise RuntimeError(down.stderr.strip())
    time.sleep(1)
    up = run(["nmcli", "--wait", "30", "connection", "up", connection], 35)
    if up.returncode:
        raise RuntimeError(up.stderr.strip())
    print("Wi-Fi reconnected; waiting for the encrypted path to resume...", flush=True)
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        check = run(["/usr/local/bin/securenet", "test"], 20)
        if check.returncode == 0:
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
except Exception as error:
    result["success"] = False
    result["error"] = str(error)
    print("Reconnect check failed:", error, flush=True)
    # Restore the same Wi-Fi profile and normal network mode before returning.
    run(["nmcli", "--wait", "25", "connection", "up", connection], 30)
    run(["/usr/local/bin/securenet", "off"], 25)
finally:
    run(["systemctl", "stop", unit + ".timer"])
    result["finished"] = datetime.now(timezone.utc).isoformat()
    output.write_text(json.dumps(result, indent=2) + "\n")
    os.chown(output, int(os.environ.get("SUDO_UID", "1000")), int(os.environ.get("SUDO_GID", "1000")))
    output.chmod(0o600)
    print("Results:", output, flush=True)
raise SystemExit(0 if result["success"] else 1)
