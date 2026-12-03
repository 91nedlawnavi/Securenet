#!/bin/bash
# Firewall rules for net-protect homelab
# Run this script on the homelab (the WireGuard server)

set -e

if [ "${1:-}" != "--force-legacy" ]; then
    echo "ERROR: configs/firewall.sh is an obsolete legacy script that flushes all iptables chains (breaking Docker/Tailscale)." >&2
    echo "Use 'configs/server-firewall.py' (homelab) or 'configs/client-guard.py' (Kali) instead." >&2
    exit 1
fi

WAN_IFACE="wlan0"
WG_IFACE="wg0"
WG_PORT="51820"
SSH_PORT="22"

# Flush existing rules
iptables -F
iptables -X
iptables -t nat -F
iptables -t nat -X
iptables -t mangle -F
iptables -t mangle -X

# Default policies
iptables -P INPUT DROP
iptables -P FORWARD DROP
iptables -P OUTPUT ACCEPT

# Allow loopback
iptables -A INPUT -i lo -j ACCEPT
iptables -A OUTPUT -o lo -j ACCEPT

# Allow established connections
iptables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT

# Allow SSH (restrict to known IPs if possible)
iptables -A INPUT -p tcp --dport $SSH_PORT -m state --state NEW -j ACCEPT

# Allow WireGuard
iptables -A INPUT -p udp --dport $WG_PORT -m state --state NEW -j ACCEPT

# Allow ICMP (ping) - limited
iptables -A INPUT -p icmp --icmp-type echo-request -m limit --limit 3/min -j ACCEPT
iptables -A INPUT -p icmp --icmp-type echo-reply -m limit --limit 3/min -j ACCEPT

# Allow inbound traffic on WireGuard interface
iptables -A INPUT -i $WG_IFACE -j ACCEPT

# Forward: WireGuard clients can access internet
iptables -A FORWARD -i $WG_IFACE -o $WAN_IFACE -j ACCEPT
iptables -A FORWARD -i $WAN_IFACE -o $WG_IFACE -m state --state ESTABLISHED,RELATED -j ACCEPT

# NAT (already handled by wg-quick PostUp, but double-check)
iptables -t nat -A POSTROUTING -o $WAN_IFACE -j MASQUERADE

# Drop invalid packets
iptables -A INPUT -m state --state INVALID -j DROP
iptables -A FORWARD -m state --state INVALID -j DROP

# Log dropped packets (rate-limited)
iptables -A INPUT -m limit --limit 5/min -j LOG --log-prefix "iptables INPUT drop: " --log-level 7
iptables -A FORWARD -m limit --limit 5/min -j LOG --log-prefix "iptables FORWARD drop: " --log-level 7

echo "Firewall configured successfully"
