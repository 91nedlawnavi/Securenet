#!/usr/bin/python3
"""Own only Net-Protect's rules; leave Docker, Tailscale, and host policy intact."""
import fcntl
import subprocess
import sys

IPTABLES = "/usr/sbin/iptables"
IN = "NETPROTECT_IN"
FORWARD = "NETPROTECT_FWD"
TAG = ["-m", "comment", "--comment", "net-protect"]


def command(args, check=True):
    result = subprocess.run([IPTABLES, "-w", "5"] + args, capture_output=True, text=True)
    if check and result.returncode:
        raise SystemExit(result.stderr.strip() or f"iptables exited with code {result.returncode}")
    return result


def ensure(table, chain, rule, insert=False):
    prefix = ["-t", table]
    if command(prefix + ["-C", chain] + rule, False).returncode:
        operation = ["-I", chain, "1"] if insert else ["-A", chain]
        command(prefix + operation + rule)


jumps = [
    ("filter", "INPUT", ["-p", "udp", "--dport", "51820"] + TAG + ["-j", "ACCEPT"]),
    ("filter", "INPUT", ["-d", "10.42.0.1/32"] + TAG + ["-j", IN]),
    ("filter", "FORWARD", ["-i", "wg0"] + TAG + ["-j", FORWARD]),
    ("filter", "FORWARD", ["-o", "wg0"] + TAG + ["-j", FORWARD]),
    ("nat", "POSTROUTING", ["-s", "10.42.0.2/32", "-o", "eno1"] + TAG + ["-j", "MASQUERADE"]),
]

if len(sys.argv) != 2 or sys.argv[1] not in ("up", "down"):
    raise SystemExit("Usage: net-protect-firewall up|down")
lock = open("/run/net-protect-server-firewall.lock", "a")
fcntl.flock(lock, fcntl.LOCK_EX)
if sys.argv[1] == "up":
    for chain in [IN, FORWARD]:
        if command(["-S", chain], False).returncode:
            command(["-N", chain])
    rules = [
        (IN, ["!", "-i", "wg0", "-j", "DROP"]),
        (IN, ["-s", "10.42.0.2/32", "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"]),
        (IN, ["-s", "10.42.0.2/32", "-p", "udp", "--dport", "53", "-j", "ACCEPT"]),
        (IN, ["-s", "10.42.0.2/32", "-p", "tcp", "-m", "multiport", "--dports", "22,53", "-j", "ACCEPT"]),
        (IN, ["-s", "10.42.0.2/32", "-p", "icmp", "-j", "ACCEPT"]),
        (IN, ["-j", "DROP"]),
        (FORWARD, ["-i", "wg0", "-o", "eno1", "-s", "10.42.0.2/32", "-j", "ACCEPT"]),
        (FORWARD, ["-i", "eno1", "-o", "wg0", "-d", "10.42.0.2/32", "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"]),
        (FORWARD, ["-j", "DROP"]),
    ]
    for chain, rule in rules:
        ensure("filter", chain, rule)
    for table, chain, rule in jumps:
        ensure(table, chain, rule, insert=True)
else:
    for table, chain, rule in reversed(jumps):
        while command(["-t", table, "-C", chain] + rule, False).returncode == 0:
            command(["-t", table, "-D", chain] + rule)
    for chain in [IN, FORWARD]:
        if command(["-S", chain], False).returncode == 0:
            command(["-F", chain])
            command(["-X", chain])
print("Net-Protect server firewall:", sys.argv[1])
