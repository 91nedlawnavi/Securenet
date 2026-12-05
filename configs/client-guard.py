#!/usr/bin/python3
"""Scoped, atomic nftables traffic guard supporting 3 modes:
- stealth: Mode 1 (inbound LAN black-hole shield; full raw outbound speed)
- vpn / on: Mode 2 (inbound black-hole + fail-closed homelab WireGuard tunnel)
- tor: Mode 3 (inbound black-hole + fail-closed transparent Tor routing, zero Tailscale/UDP/IPv6)
"""
import fcntl
import json
import os
import pwd
import subprocess
import sys

TABLE = "net_protect_client"


def tor_uid():
    for name in ("debian-tor", "tor"):
        try:
            uid = pwd.getpwnam(name).pw_uid
        except KeyError:
            continue
        if uid == 0:
            raise RuntimeError("Tor needs a dedicated non-root service account.")
        return uid
    raise RuntimeError("The Tor service account is missing. Install the Tor package first.")


STEALTH_RULES = """table inet net_protect_client {
    counter blocked_input { }
    counter blocked_output { }
    counter blocked_forward { }
    chain input {
        type filter hook input priority -50; policy drop;
        iifname "lo" accept
        ct state established,related accept
        iifname "virbr0" accept
        meta nfproto ipv4 udp sport 67 udp dport 68 accept
        meta nfproto ipv6 udp sport 547 udp dport 546 ip6 saddr fe80::/10 ip6 daddr { fe80::/10, ff02::/16 } accept
        ip6 saddr fe80::/10 ip6 daddr { fe80::/10, ff02::/16 } icmpv6 type { nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept
        counter name blocked_input drop
    }
}
"""

VPN_RULES = """table inet net_protect_client {
    counter blocked_input { }
    counter blocked_output { }
    counter blocked_forward { }
    chain input {
        type filter hook input priority -50; policy drop;
        iifname "lo" accept
        ct state established,related accept
        iifname "net-protect" ct state established,related accept
        iifname "tailscale0" accept
        iifname "virbr0" accept
        meta nfproto ipv4 udp sport 67 udp dport 68 accept
        meta nfproto ipv6 udp sport 547 udp dport 546 ip6 saddr fe80::/10 ip6 daddr { fe80::/10, ff02::/16 } accept
        ip6 saddr fe80::/10 ip6 daddr { fe80::/10, ff02::/16 } icmpv6 type { nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept
        counter name blocked_input drop
    }
    chain output {
        type filter hook output priority -50; policy drop;
        oifname "lo" accept
        meta nfproto ipv4 oifname "net-protect" accept
        meta mark 0xca6c meta l4proto udp accept
        udp dport 53 counter name blocked_output reject with icmpx type admin-prohibited
        tcp dport { 53, 853 } counter name blocked_output reject with icmpx type admin-prohibited
        oifname "tailscale0" accept
        meta mark & 0x00ff0000 == 0x00080000 accept
        meta nfproto ipv4 udp sport 68 udp dport 67 accept
        meta nfproto ipv6 udp sport 546 udp dport 547 ip6 daddr { fe80::/10, ff02::/16 } accept
        ip6 daddr { fe80::/10, ff02::/16 } icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } accept
        counter name blocked_output reject with icmpx type admin-prohibited
    }
    chain forward {
        type filter hook forward priority -50; policy drop;
        meta nfproto ipv4 oifname "net-protect" accept
        iifname "net-protect" ct state established,related accept
        oifname "tailscale0" accept
        iifname "virbr0" oifname "virbr0" accept
        counter name blocked_forward reject with icmpx type admin-prohibited
    }
}
"""


def build_tor_rules():
    uid = tor_uid()
    return f"""table inet net_protect_client {{
    counter blocked_input {{ }}
    counter blocked_output {{ }}
    counter blocked_forward {{ }}
    chain input {{
        type filter hook input priority -50; policy drop;
        iifname "lo" accept
        meta nfproto ipv4 ct state established,related accept
        meta nfproto ipv4 udp sport 67 udp dport 68 accept
        counter name blocked_input drop
    }}
    chain dstnat {{
        type nat hook output priority -100; policy accept;
        meta nfproto ipv6 return
        meta skuid {uid} return
        meta nfproto ipv4 udp dport 53 dnat ip to 127.0.0.1:5353
        # Tor DNSPort speaks UDP. Leave TCP/53 for the output filter to reject.
        tcp dport 53 return
        meta nfproto ipv4 ip daddr 127.0.0.0/8 return
        meta nfproto ipv4 ip daddr 10.192.0.0/10 meta l4proto tcp dnat ip to 127.0.0.1:9040
        meta nfproto ipv4 ip daddr {{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 169.254.0.0/16, 224.0.0.0/4, 255.255.255.255/32 }} return
        meta nfproto ipv4 meta l4proto tcp dnat ip to 127.0.0.1:9040
    }}
    chain output {{
        type filter hook output priority -50; policy drop;
        meta skuid != {uid} tcp dport 53 counter name blocked_output reject with tcp reset
        oifname "lo" accept
        # An OUTPUT DNAT packet may still have the original uplink in the hook state.
        ct status dnat ip daddr 127.0.0.1 accept
        meta nfproto ipv4 meta skuid {uid} ip daddr != {{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10 }} meta l4proto tcp accept
        meta nfproto ipv4 udp sport 68 udp dport 67 accept
        counter name blocked_output reject with icmpx type admin-prohibited
    }}
    chain forward {{
        type filter hook forward priority -50; policy drop;
        counter name blocked_forward reject with icmpx type admin-prohibited
    }}
}}
"""


def active_mode():
    res = subprocess.run(["nft", "-j", "list", "table", "inet", TABLE], capture_output=True, text=True)
    if res.returncode != 0:
        tables = subprocess.check_output(["nft", "list", "tables"], text=True)
        if f"table inet {TABLE}" not in tables.splitlines():
            return "off"
        raise RuntimeError(res.stderr.strip())
    chains = {}
    for entry in json.loads(res.stdout)["nftables"]:
        if "chain" in entry:
            chain = entry["chain"]
            chains[chain["name"]] = (chain.get("type"), chain.get("hook"), chain.get("policy"))
    expected = {"input": ("filter", "input", "drop")}
    if chains == expected:
        return "stealth"
    expected.update(output=("filter", "output", "drop"), forward=("filter", "forward", "drop"))
    if chains == expected:
        return "vpn"
    expected["dstnat"] = ("nat", "output", "accept")
    if chains == expected:
        return "tor"
    raise RuntimeError("Unrecognized SecureNet firewall table. Reapply the intended mode.")


def apply_atomic(rules_text):
    prefix = f"table inet {TABLE}\ndelete table inet {TABLE}\n"
    subprocess.run(["nft", "-f", "-"], input=prefix + rules_text, text=True, check=True)


def main():
    action = sys.argv[1] if len(sys.argv) == 2 else ""
    if action in ("on", "vpn"):
        apply_atomic(VPN_RULES)
    elif action == "vpn-pre-up":
        # A delayed NetworkManager dispatcher must not replace a newer Tor guard.
        mode = active_mode()
        if mode == "tor":
            raise RuntimeError("Tor mode is armed.")
        if mode != "vpn":
            apply_atomic(VPN_RULES)
    elif action == "tor":
        apply_atomic(build_tor_rules())
    elif action == "stealth":
        apply_atomic(STEALTH_RULES)
    elif action == "off":
        apply_atomic("")
    elif action == "check":
        prefix = f"table inet {TABLE}\ndelete table inet {TABLE}\n"
        for rules in (STEALTH_RULES, VPN_RULES, build_tor_rules()):
            subprocess.run(["nft", "--check", "-f", "-"], input=prefix + rules, text=True, check=True)
    elif action == "mode":
        mode = active_mode()
        print(mode)
        raise SystemExit(0 if mode != "off" else 1)
    elif action == "status":
        mode = active_mode()
        print(f"armed ({mode})" if mode != "off" else "off")
        raise SystemExit(0 if mode != "off" else 1)
    else:
        raise SystemExit("Usage: net-protect-guard on|vpn|vpn-pre-up|tor|stealth|off|check|status|mode")


if __name__ == "__main__":
    try:
        if os.geteuid() != 0:
            sys.exit("Run with sudo.")
        # Separate from the CLI lock: nmcli can wait for this dispatcher.
        with open("/run/net-protect-firewall.lock", "a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            main()
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
        sys.exit(f"Firewall error: {error}")
