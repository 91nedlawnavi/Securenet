#!/usr/bin/env python3
"""Provision the audited Debian homelab. Refuses to replace a server identity."""
import fcntl
import json
import os
from pathlib import Path
import shutil
import subprocess

from network_config import valid_key, write_file

if os.geteuid() != 0:
    raise SystemExit("Run with sudo on the homelab.")
os.umask(0o077)
source = Path(__file__).resolve().parent
try:
    public = json.loads((source / "server-peer.json").read_text())["client_public_key"]
except (OSError, ValueError, KeyError, TypeError):
    raise SystemExit("Provide a client_public_key in tools/server-peer.json.") from None
if not valid_key(public):
    raise SystemExit("Invalid client public key.")
commands = ["wg", "wg-quick", "ip", "iptables", "unbound-checkconf", "systemctl", "sysctl"]
missing = [name for name in commands if shutil.which(name) is None]
if missing:
    raise SystemExit("Missing server programs: " + ", ".join(missing))
if "eno1" not in subprocess.check_output(["ip", "-4", "route", "get", "1.1.1.1"], text=True).split():
    raise SystemExit("Expected eno1 as the homelab IPv4 uplink.")
configs = source.parent / "configs"
firewall = (configs / "server-firewall.py").read_bytes()
resolver = (configs / "server-unbound.conf").read_bytes()
lock = Path("/run/net-protect-server.lock").open("a")
fcntl.flock(lock, fcntl.LOCK_EX)
directory = Path("/etc/wireguard")
directory.mkdir(mode=0o700, exist_ok=True)
directory.chmod(0o700)
private_file = directory / "server_private.key"
public_file = directory / "server_public.key"
config_file = directory / "wg0.conf"
if private_file.exists():
    private = private_file.read_text().strip()
    if not valid_key(private):
        raise SystemExit("Invalid existing server private key.")
elif config_file.exists() or public_file.exists():
    raise SystemExit("Existing server identity found. Refusing to replace it.")
else:
    private = subprocess.check_output(["wg", "genkey"], text=True).strip()
server_public = subprocess.run(["wg", "pubkey"], input=private + "\n", text=True, capture_output=True, check=True).stdout.strip()
config = f"""[Interface]
Address = 10.42.0.1/24
ListenPort = 51820
PrivateKey = {private}
PostUp = /usr/local/sbin/net-protect-firewall up
PostDown = /usr/local/sbin/net-protect-firewall down

[Peer]
PublicKey = {public}
AllowedIPs = 10.42.0.2/32
"""
if config_file.exists() and config_file.read_text() != config:
    raise SystemExit("Existing wg0 configuration differs. Refusing to replace it.")
if public_file.exists() and public_file.read_text().strip() != server_public:
    raise SystemExit("Existing server public key differs. Refusing to replace it.")
write_file(private_file, private + "\n", 0o600)
write_file(public_file, server_public + "\n", 0o600)
write_file(config_file, config, 0o600)
write_file(Path("/usr/local/sbin/net-protect-firewall"), firewall, 0o755)
write_file(Path("/etc/unbound/unbound.conf.d/net-protect.conf"), resolver, 0o644)
# ip-freebind in the resolver config avoids a dependency cycle between
# Unbound's Before=nss-lookup.target and wg-quick's After=nss-lookup.target.
forwarding = Path("/etc/sysctl.d/90-net-protect.conf")
write_file(forwarding, "# Forward the VPN client to the internet.\nnet.ipv4.ip_forward = 1\n", 0o644)
subprocess.run(["unbound-checkconf"], check=True)
subprocess.run(["/usr/sbin/sysctl", "-w", "net.ipv4.ip_forward=1"], check=True)
subprocess.run(["systemctl", "daemon-reload"], check=True)
subprocess.run(["systemctl", "enable", "--now", "wg-quick@wg0"], check=True)
subprocess.run(["systemctl", "enable", "unbound"], check=True)
subprocess.run(["systemctl", "restart", "unbound"], check=True)
print("Homelab WireGuard and DNS resolver configured; server private key has not left this host.")
