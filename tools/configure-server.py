#!/usr/bin/env python3
"""Provision the audited Debian homelab. Refuses to replace a server identity."""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess

if os.geteuid() != 0:
    raise SystemExit("Run with sudo on the homelab.")
if Path("/etc/wireguard/wg0.conf").exists():
    raise SystemExit("A server configuration already exists. Audit it instead of replacing it.")
os.umask(0o077)
source = Path(__file__).resolve().parent
peer = json.loads((source / "server-peer.json").read_text())
public = peer["client_public_key"]
if not re.fullmatch(r"[A-Za-z0-9+/]{43}=", public):
    raise SystemExit("Invalid client public key.")
if "eno1" not in subprocess.check_output(["ip", "-4", "route", "get", "1.1.1.1"], text=True).split():
    raise SystemExit("Unexpected uplink: audit before continuing.")
directory = Path("/etc/wireguard")
directory.mkdir(mode=0o700, exist_ok=True)
directory.chmod(0o700)
private = subprocess.check_output(["wg", "genkey"], text=True).strip()
server_public = subprocess.run(["wg", "pubkey"], input=private + "\n", text=True, capture_output=True, check=True).stdout.strip()
(directory / "server_private.key").write_text(private + "\n")
(directory / "server_public.key").write_text(server_public + "\n")
(directory / "wg0.conf").write_text(f"""[Interface]
Address = 10.42.0.1/24
ListenPort = 51820
PrivateKey = {private}
PostUp = /usr/local/sbin/net-protect-firewall up
PostDown = /usr/local/sbin/net-protect-firewall down

[Peer]
PublicKey = {public}
AllowedIPs = 10.42.0.2/32
""")
for path in directory.iterdir():
    if path.name in ("wg0.conf", "server_private.key", "server_public.key"):
        path.chmod(0o600)
configs = source.parent / "configs"
firewall_src = configs / "server-firewall.py" if (configs / "server-firewall.py").exists() else source / "server-firewall.py"
unbound_src = configs / "server-unbound.conf" if (configs / "server-unbound.conf").exists() else source / "server-unbound.conf"
shutil.copyfile(firewall_src, "/usr/local/sbin/net-protect-firewall")
Path("/usr/local/sbin/net-protect-firewall").chmod(0o755)
shutil.copyfile(unbound_src, "/etc/unbound/unbound.conf.d/net-protect.conf")
Path("/etc/unbound/unbound.conf.d/net-protect.conf").chmod(0o644)
# ip-freebind in the resolver config avoids a dependency cycle between
# Unbound's Before=nss-lookup.target and wg-quick's After=nss-lookup.target.
forwarding = Path("/etc/sysctl.d/90-net-protect.conf")
forwarding.write_text("# Forward the authenticated VPN client to the internet.\nnet.ipv4.ip_forward = 1\n")
forwarding.chmod(0o644)
subprocess.run(["unbound-checkconf"], check=True)
subprocess.run(["/usr/sbin/sysctl", "-w", "net.ipv4.ip_forward=1"], check=True)
subprocess.run(["systemctl", "daemon-reload"], check=True)
subprocess.run(["systemctl", "enable", "--now", "wg-quick@wg0"], check=True)
subprocess.run(["systemctl", "enable", "unbound"], check=True)
subprocess.run(["systemctl", "restart", "unbound"], check=True)
print("Homelab WireGuard and DNS resolver configured; server private key has not left this host.")
