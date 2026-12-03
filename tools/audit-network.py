#!/usr/bin/env python3
"""Read-only local network audit. Run with sudo; never prints WireGuard secrets."""
import hashlib
import os
from pathlib import Path
import re
import subprocess


def scrub(text):
    text = re.sub(r"(?im)^(\s*(?:PrivateKey|PresharedKey)\s*=).*$", r"\1 [REDACTED]", text)
    text = re.sub(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{43}=(?![A-Za-z0-9+/=])", "[REDACTED_WG_KEY]", text)
    text = re.sub(r"(?i)(echo\s+)(['\"])[^'\"\n]+\2(?=\s*\|\s*sudo)", r"\1'[REDACTED]'", text)
    text = re.sub(r"(?im)^(\s*[\w-]*(?:password|passwd|token|secret)[\w-]*\s*[:=]).*$", r"\1 [REDACTED]", text)
    return text


def run(args):
    print("\n$ " + " ".join(args), flush=True)
    try:
        result = subprocess.run(args, capture_output=True, text=True, timeout=20)
        print(scrub(result.stdout + result.stderr).strip())
        print("exit:", result.returncode)
    except (OSError, subprocess.TimeoutExpired) as error:
        print(type(error).__name__, str(error))


def read(path):
    print("\nFILE:", path)
    try:
        print(scrub(path.read_text()))
    except (OSError, UnicodeError) as error:
        print(type(error).__name__, str(error))


for directory in ["/etc/wireguard", "/opt/net-protect/client", "/etc/resolvconf/resolv.conf.d"]:
    print("\nDIRECTORY:", directory)
    try:
        for path in sorted(Path(directory).iterdir()):
            stat = path.lstat()
            print(path, oct(stat.st_mode & 0o777), "uid:", stat.st_uid, "bytes:", stat.st_size)
    except OSError as error:
        print(error)

paths = list(Path("/etc/wireguard").glob("*.conf"))
paths += list(Path("/opt/net-protect/client").glob("*.conf"))
paths += list(Path("/etc/unbound").glob("**/*.conf"))
paths += [Path(p) for p in ["/etc/tor/torrc", "/etc/resolvconf.conf", "/etc/resolvconf/interface-order", "/etc/resolvconf/resolv.conf.d/head", "/etc/resolvconf/resolv.conf.d/base", "/etc/resolvconf/resolv.conf.d/tail"]]
for path in paths:
    if path.exists():
        read(path)

print("\nWireGuard configuration identity comparisons (SHA256 fingerprints only):")
paths += [Path(__file__).resolve().parents[1] / "client/net-protect.conf"]
for path in paths:
    if not path.is_file() or path.suffix != ".conf" or "net-protect" not in str(path) and "wireguard" not in str(path):
        continue
    try:
        for label, value in re.findall(r"(?m)^\s*(PrivateKey|PublicKey)\s*=\s*([^\s#]+)", path.read_text()):
            if label == "PrivateKey":
                process = subprocess.run(["wg", "pubkey"], input=value + "\n", capture_output=True, text=True)
                value = process.stdout.strip()
                label = "derived local public key"
            else:
                label = "peer public key"
            if value:
                print(path, label, hashlib.sha256(value.encode()).hexdigest()[:16])
    except OSError as error:
        print(path, error)

for args in [
    ["wg", "show"],
    ["ip", "-d", "link", "show", "wg0"],
    ["nft", "list", "ruleset"],
    ["iptables-save"],
    ["ip6tables-save"],
    ["ss", "-lntup"],
    ["resolvconf", "-l"],
    ["systemctl", "show", "tor@default", "--property=Id,ActiveState,SubState,UnitFileState"],
    ["journalctl", "-b", "-u", "wg-quick@wg0", "-u", "unbound", "-u", "tor@default", "--no-pager", "-n", "100"],
    ["unbound-checkconf"],
    ["dpkg-query", "-W", "-f=${Package} ${Version}\n", "wireguard-tools", "network-manager", "resolvconf", "openresolv", "unbound", "tor"],
]:
    run(args)
