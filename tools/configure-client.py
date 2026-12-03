#!/usr/bin/env python3
"""Stage the audited 3-mode Kali client (Wi-Fi Stealth, Tor Burner, and Homelab VPN)."""
import configparser
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import uuid

if os.geteuid() != 0:
    raise SystemExit("Run with sudo on Kali.")
os.umask(0o077)
base = Path(__file__).resolve().parents[1]
client_config = base / "client/net-protect.conf"

# Read the local WireGuard profile before modifying system files.
wireguard = configparser.ConfigParser(interpolation=None)
try:
    with client_config.open() as config:
        wireguard.read_file(config)
    endpoint = wireguard["Peer"]["Endpoint"]
    private = wireguard["Interface"]["PrivateKey"]
    public = (base / "client/server-public.key").read_text().strip()
except (OSError, configparser.Error, KeyError):
    raise SystemExit("Provide client/net-protect.conf and client/server-public.key before configuring SecureNet.")

probe_path = base / "probe-result.json"
egress_ipv4 = None
if probe_path.exists():
    result = json.loads(probe_path.read_text())
    endpoint = result.get("selected_endpoint", endpoint)
    probe = next((item for item in result.get("endpoints", []) if item.get("endpoint") == endpoint and item.get("https_ok")), None)
    if probe:
        egress_ipv4 = probe.get("egress_ipv4")

mtu = 1220 if endpoint.startswith("100.") else 1380
# 1. Install helper scripts, NetworkManager stealth config, and Tor configuration
install_targets = [
    (base / "securenet", Path("/usr/local/bin/securenet"), 0o755),
    (base / "configs/client-guard.py", Path("/usr/local/sbin/net-protect-guard"), 0o755),
    (base / "configs/nm-stealth.conf", Path("/etc/NetworkManager/conf.d/95-net-protect-stealth.conf"), 0o644),
    (base / "configs/torrc", Path("/etc/tor/torrc"), 0o644),
]
for source, target, mode in install_targets:
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, target)
    target.chmod(mode)
    os.chown(target, 0, 0)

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
endpoint={endpoint}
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
profile.write_text(profile_text)
profile.chmod(0o600)

settings = Path("/etc/net-protect/client.json")
settings.parent.mkdir(mode=0o700, exist_ok=True)
settings.write_text(
    json.dumps(
        {
            "endpoint": endpoint,
            "observed_egress_ipv4_at_setup": egress_ipv4,
            "autoconnect": False,
            "modes": ["stealth", "vpn", "tor"],
        },
        indent=2,
    )
    + "\n"
)
settings.chmod(0o600)

dispatcher = Path("/etc/NetworkManager/dispatcher.d/pre-up.d/85-net-protect")
dispatcher.write_text(
    '#!/bin/sh\n'
    '# Arm before NetworkManager completes activation; never clear on an unexpected drop.\n'
    '[ "$1" = "net-protect" ] || exit 0\n'
    '[ "$2" = "pre-up" ] || exit 0\n'
    'exec /usr/local/sbin/net-protect-guard on\n'
)
dispatcher.chmod(0o755)

dropin = Path("/etc/NetworkManager/conf.d/90-net-protect-dns.conf")
dropin.write_text("# NetworkManager owns DNS in normal, stealth, and VPN modes.\n[main]\ndns=default\nrc-manager=symlink\n")
dropin.chmod(0o644)

subprocess.run(["systemctl", "disable", "--now", "wg-quick@wg0"], check=True)
subprocess.run(["systemctl", "disable", "unbound"], check=True)
cleanup = subprocess.run(["resolvconf", "-d", "tun.net-protect", "-f"], capture_output=True, text=True)
if cleanup.returncode and Path("/run/resolvconf/interface/tun.net-protect").exists():
    raise RuntimeError("Could not remove the orphaned resolver record: " + cleanup.stderr)

subprocess.run(["nmcli", "general", "reload", "conf"], check=True)
subprocess.run(["nmcli", "general", "reload", "dns-rc"], check=True)
subprocess.run(["nmcli", "connection", "load", str(profile)], check=True)

# 3. Validate Tor config and restart tor@default.service cleanly
subprocess.run(
    ["/usr/bin/tor", "--defaults-torrc", "/usr/share/tor/tor-service-defaults-torrc", "-f", "/etc/tor/torrc", "--RunAsDaemon", "0", "--verify-config"],
    check=True,
)
subprocess.run(["systemctl", "reset-failed", "tor@default.service", "tor.service"], check=False)
subprocess.run(["systemctl", "restart", "tor@default.service"], check=True)

# 4. Validate all 3 nftables guard modes
subprocess.run(["/usr/local/sbin/net-protect-guard", "check"], check=True)

if (base / "qrcode.png").exists():
    (base / "qrcode.png").chmod(0o600)
if Path("/etc/wireguard/wg0.conf").exists():
    Path("/etc/wireguard/wg0.conf").chmod(0o600)

client_config.write_text(
    f"""# Archive/import configuration; use securenet for the managed guard and DNS.
[Interface]
Address = 10.42.0.2/32
PrivateKey = {private}
DNS = 10.42.0.1
MTU = {mtu}

[Peer]
PublicKey = {public}
Endpoint = {endpoint}
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
"""
)
client_config.chmod(0o600)
print("Client staged with 3 modes (stealth, tor, vpn); tor@default repaired and active.")
