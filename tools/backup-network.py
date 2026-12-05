#!/usr/bin/env python3
"""Create a root-only, timestamped backup before network changes."""
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shutil
import subprocess

if os.geteuid() != 0:
    raise SystemExit("Run this backup with sudo.")
os.umask(0o077)
base = Path("/var/backups/net-protect") / datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
base.mkdir(parents=True, mode=0o700)
base.parent.chmod(0o700)
checkout = Path(__file__).resolve().parents[1]
sources = [
    "/etc/resolv.conf", "/run/NetworkManager/resolv.conf", "/run/resolvconf",
    "/etc/NetworkManager/NetworkManager.conf", "/etc/NetworkManager/conf.d",
    "/etc/NetworkManager/dispatcher.d/pre-up.d/85-net-protect", "/etc/net-protect",
    "/run/NetworkManager/conf.d/95-net-protect-tor-dns.conf", "/run/net-protect-tor-resolv.conf",
    "/etc/NetworkManager/system-connections", "/etc/wireguard", "/etc/unbound",
    "/etc/tor/torrc", "/etc/sysctl.conf", "/etc/sysctl.d",
    "/etc/systemd/system/wg-quick@wg0.service.d",
    "/etc/systemd/system/wg-quick@net-protect.service.d",
    "/usr/local/bin/securenet", "/usr/local/sbin/net-protect-firewall",
    "/usr/local/sbin/net-protect-guard",
    str(checkout / "client/net-protect.conf"), str(checkout / "qrcode.png"),
    str(checkout / "README.md"), str(checkout / "setup.sh"),
    str(checkout / "deploy.sh"), str(checkout / "configs"),
    str(checkout / "securenet"),
]
manifest = {"backup": str(base), "files": [], "absent": [], "snapshot_errors": {}}
for source in sources:
    path = Path(source)
    if not path.exists() and not path.is_symlink():
        manifest["absent"].append(source)
        continue
    target = base / "files" / source.lstrip("/")
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.is_symlink():
        target.symlink_to(os.readlink(path))
    elif path.is_dir():
        shutil.copytree(path, target, symlinks=True)
    else:
        shutil.copy2(path, target, follow_symlinks=False)
    manifest["files"].append(source)
commands = {
    "iptables.txt": ["/usr/sbin/iptables-save"],
    "ip6tables.txt": ["/usr/sbin/ip6tables-save"],
    "nftables.txt": ["/usr/sbin/nft", "list", "ruleset"],
    "ipv4-rules.txt": ["ip", "-4", "rule"],
    "ipv4-routes.txt": ["ip", "-4", "route", "show", "table", "all"],
    "ipv6-rules.txt": ["ip", "-6", "rule"],
    "ipv6-routes.txt": ["ip", "-6", "route", "show", "table", "all"],
    "services.txt": ["systemctl", "show", "wg-quick@wg0", "wg-quick@net-protect", "unbound", "tor", "tor@default", "--property=Id,ActiveState,SubState,UnitFileState"],
    "packages.txt": ["dpkg-query", "-W"],
}
for name, command in commands.items():
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=30)
        (base / name).write_text(result.stdout + result.stderr)
        if result.returncode:
            manifest["snapshot_errors"][name] = f"exit {result.returncode}"
    except (OSError, subprocess.TimeoutExpired) as error:
        (base / name).write_text(str(error))
        manifest["snapshot_errors"][name] = str(error)
(base / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
print(base)
