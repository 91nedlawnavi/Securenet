#!/usr/bin/env python3
"""Stage the audited 3-mode Kali client (Wi-Fi Stealth, Tor Burner, and Homelab VPN)."""
import fcntl
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import sys
import uuid

from network_config import client_profile, resolved_endpoint, write_file

if os.geteuid() != 0:
    raise SystemExit("Run with sudo on Kali.")
os.umask(0o077)
base = Path(__file__).resolve().parents[1]
private, public, endpoint = client_profile(base)
probe_path = base / "probe-result.json"
egress_ipv4 = None
if probe_path.exists():
    try:
        result = json.loads(probe_path.read_text())
        selected = result.get("selected_endpoint")
        same_profile = (result.get("profile_endpoint") == endpoint and result.get("peer_public_key") == public)
        if selected and (selected == endpoint or same_profile):
            for probe in result.get("endpoints", []):
                if probe.get("endpoint") == selected and all(probe.get(k) is True for k in ("handshake", "dns", "https_ok")):
                    endpoint, egress_ipv4 = selected, probe.get("egress_ipv4")
                    break
    except (ValueError, TypeError, AttributeError):
        print("Ignoring invalid optional probe results.", file=sys.stderr)
try:
    transport, tailnet = resolved_endpoint(endpoint)
except (ValueError, OSError) as error:
    raise SystemExit(f"Could not resolve the WireGuard endpoint: {error}") from None
mtu = 1220 if tailnet else 1380

# Preflight the files and binaries before replacing the installed client.
commands = ["nmcli", "wg", "nft", "tor", "systemctl", "hostnamectl", "ip", "dig", "ping", "curl"]
missing = [name for name in commands if shutil.which(name) is None]
if missing:
    raise SystemExit("Missing client programs: " + ", ".join(missing))
cli = runpy.run_path(str(base / "securenet"))
lock = cli["MODE_LOCK"].open("a")
fcntl.flock(lock, fcntl.LOCK_EX)
subprocess.run(["tor", "--defaults-torrc", "/usr/share/tor/tor-service-defaults-torrc",
                "-f", str(base / "configs/torrc"), "--verify-config"], check=True)
subprocess.run([sys.executable, str(base / "configs/client-guard.py"), "check"], check=True)
install_targets = [
    (base / "securenet", Path("/usr/local/bin/securenet"), 0o755),
    (base / "configs/client-guard.py", Path("/usr/local/sbin/net-protect-guard"), 0o755),
    (base / "configs/nm-stealth.conf", Path("/etc/NetworkManager/conf.d/95-net-protect-stealth.conf"), 0o644),
    (base / "configs/torrc", Path("/etc/tor/torrc"), 0o644),
]
for source, target, permissions in install_targets:
    write_file(target, source.read_bytes(), permissions)
mode = cli["guard_mode"]()
if mode != "off":
    subprocess.run([str(cli["GUARD"]), mode], check=True)

# 2. Stage or preserve the NetworkManager WireGuard profile (Mode 2)
profile = Path("/etc/NetworkManager/system-connections/net-protect.nmconnection")
profile_uuid = str(uuid.uuid4())
if profile.exists():
    existing = profile.read_text()
    match = re.search(r"(?m)^uuid=(.+)$", existing)
    if match:
        profile_uuid = match.group(1)

profile_text = f"""[connection]
id=net-protect
uuid={profile_uuid}
type=wireguard
interface-name=net-protect
autoconnect=false

[wireguard]
private-key={private}
private-key-flags=0
fwmark=51820
mtu={mtu}
ip4-auto-default-route=1
peer-routes=true

[wireguard-peer.{public}]
endpoint={transport}
persistent-keepalive=25
allowed-ips=0.0.0.0/0;

[ipv4]
address1=10.42.0.2/32
dns=10.42.0.1;
dns-priority=-1000
ignore-auto-dns=true
method=manual

[ipv6]
method=disabled
dns-priority=-1000
"""
write_file(profile, profile_text, 0o600)

settings = Path("/etc/net-protect/client.json")
settings.parent.mkdir(mode=0o700, exist_ok=True)
client_settings = {
    "endpoint": endpoint,
    "uses_tailscale": tailnet,
    "observed_egress_ipv4_at_setup": egress_ipv4,
    "autoconnect": False,
    "modes": ["stealth", "vpn", "tor"],
}
write_file(settings, json.dumps(client_settings, indent=2) + "\n", 0o600)

dispatcher = Path("/etc/NetworkManager/dispatcher.d/pre-up.d/85-net-protect")
write_file(dispatcher,
    '#!/bin/sh\n'
    '# Arm before NetworkManager completes activation; never clear on an unexpected drop.\n'
    '[ "$1" = "net-protect" ] || exit 0\n'
    '[ "$2" = "pre-up" ] || exit 0\n'
    'exec /usr/local/sbin/net-protect-guard vpn-pre-up\n', 0o755
)

dropin = Path("/etc/NetworkManager/conf.d/90-net-protect-dns.conf")
write_file(dropin, "[main]\ndns=default\nrc-manager=symlink\n", 0o644)

# Retire an old wg-quick client only if its identity matches this profile.
legacy = Path("/etc/wireguard/wg0.conf")
if legacy.exists() and re.search(r"(?im)^PrivateKey[ \t]*=[ \t]*" + re.escape(private) + r"[ \t]*$", legacy.read_text()):
    subprocess.run(["systemctl", "disable", "--now", "wg-quick@wg0"], check=True)
if Path("/run/resolvconf/interface/tun.net-protect").exists():
    subprocess.run(["resolvconf", "-d", "tun.net-protect", "-f"], check=True)

subprocess.run(["nmcli", "connection", "load", str(profile)], check=True)
cli["set_resolver"](tor_dns=mode == "tor")
subprocess.run(["systemctl", "reset-failed", "tor@default.service"], capture_output=True)
subprocess.run(["systemctl", "restart", "tor@default.service"], check=True)
print("SecureNet client installed. Run 'securenet status' to inspect the active mode.")
