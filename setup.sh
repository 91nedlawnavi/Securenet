#!/bin/bash
# Full hardened WireGuard + Tor + DNS-over-TLS setup
# Run on the homelab as root: sudo bash setup.sh

set -euo pipefail
umask 077

if [ "${1:-}" != "--force-legacy" ]; then
    echo "ERROR: setup.sh is an obsolete legacy script that overwrites WireGuard keys and flushes all iptables rules." >&2
    echo "Use 'sudo python3 tools/configure-server.py' (homelab) or 'sudo python3 tools/configure-client.py' (Kali) instead." >&2
    exit 1
fi

echo "=== Net-Protect Full Hardening Setup ==="

# --- Detect WAN interface ---
WAN_IFACE=$(ip route show default | head -1 | awk '{print $5}')
: "${WAN_IFACE:?No default IPv4 uplink found}"
echo "WAN Interface: $WAN_IFACE"

# --- Get home public IP ---
PUBLIC_IP=$(curl -q -4fsS --max-time 10 https://api.ipify.org)
echo "Public IP: $PUBLIC_IP"

# --- Install packages ---
echo "Installing packages..."
apt-get update -qq
apt-get install -y -qq wireguard tor unbound unbound-anchor iptables resolvconf qrencode

# --- Enable IP forwarding ---
echo "Enabling IP forwarding..."
echo "net.ipv4.ip_forward=1" >> /etc/sysctl.conf
sysctl -w net.ipv4.ip_forward=1

# --- Generate keys ---
echo "Generating WireGuard keys..."
mkdir -p /etc/wireguard
chmod 700 /etc/wireguard

wg genkey | tee /etc/wireguard/server_private.key | wg pubkey | tee /etc/wireguard/server_public.key > /dev/null
SERVER_PRIV=$(cat /etc/wireguard/server_private.key)
SERVER_PUB=$(cat /etc/wireguard/server_public.key)

wg genkey | tee /etc/wireguard/client_private.key | wg pubkey | tee /etc/wireguard/client_public.key > /dev/null
CLIENT_PRIV=$(cat /etc/wireguard/client_private.key)
CLIENT_PUB=$(cat /etc/wireguard/client_public.key)

chmod 600 /etc/wireguard/server_private.key /etc/wireguard/client_private.key
chown root:root /etc/wireguard/server_private.key

# --- Write server config ---
echo "Writing server config..."
cat > /etc/wireguard/wg0.conf <<EOF
[Interface]
Address = 10.42.0.1/24
ListenPort = 51820
PrivateKey = $SERVER_PRIV
PostUp = iptables -A FORWARD -i wg0 -j ACCEPT; iptables -t nat -A POSTROUTING -o $WAN_IFACE -j MASQUERADE
PostDown = iptables -D FORWARD -i wg0 -j ACCEPT; iptables -t nat -D POSTROUTING -o $WAN_IFACE -j MASQUERADE

[Peer]
PublicKey = $CLIENT_PUB
AllowedIPs = 10.42.0.2/32
EOF
chmod 600 /etc/wireguard/wg0.conf

# --- Write client config ---
echo "Writing client config..."
mkdir -p /opt/net-protect/client
cat > /opt/net-protect/client/net-protect.conf <<EOF
[Interface]
Address = 10.42.0.2/32
PrivateKey = $CLIENT_PRIV
DNS = 10.42.0.1

[Peer]
PublicKey = $SERVER_PUB
Endpoint = $PUBLIC_IP:51820
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
EOF
chmod 600 /opt/net-protect/client/net-protect.conf

# --- Configure Unbound (DNS-over-TLS) ---
echo "Configuring Unbound..."
mkdir -p /var/lib/unbound
unbound-anchor -a /var/lib/unbound/root.key -v 2>/dev/null || true

cat > /etc/unbound/unbound.conf.d/net-protect.conf <<'EOF'
server:
    interface: 10.42.0.1
    interface: 127.0.0.1
    access-control: 10.42.0.0/24 allow
    hide-identity: yes
    hide-version: yes
    harden-glue: yes
    harden-dnssec-stripped: yes
    use-caps-for-id: yes
    cache-min-ttl: 300
    cache-max-ttl: 86400
    do-ip6: no
    prefetch: yes
    num-threads: 2
    rrset-roundrobin: yes
    minimal-responses: yes
    qname-minimisation: yes
    serve-expired: yes

forward-zone:
    name: "."
    forward-addr: 1.1.1.1@853#one.one.one.one
    forward-addr: 8.8.8.8@853#dns.google
    forward-tls-upstream: yes
EOF

systemctl restart unbound
systemctl enable unbound

# --- Configure Tor ---
echo "Configuring Tor..."
cat > /etc/tor/torrc <<'EOF'
SocksPort 10.42.0.2:9050
SocksPort 127.0.0.1:9050
SocksPolicy accept 10.42.0.0/24
SocksPolicy accept 127.0.0.1
RunAsDaemon 1
SafeLogging 1
Log notice syslog
NumCPUs 2
ConnLimit 1000
EOF

systemctl restart tor
systemctl enable tor

# --- Configure Firewall ---
echo "Configuring firewall..."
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

# Allow SSH
iptables -A INPUT -p tcp --dport 22 -m state --state NEW -j ACCEPT

# Allow WireGuard
iptables -A INPUT -p udp --dport 51820 -m state --state NEW -j ACCEPT

# Allow ICMP (limited)
iptables -A INPUT -p icmp --icmp-type echo-request -m limit --limit 3/min -j ACCEPT
iptables -A INPUT -p icmp --icmp-type echo-reply -m limit --limit 3/min -j ACCEPT

# Allow inbound on WireGuard
iptables -A INPUT -i wg0 -j ACCEPT

# Forward rules
iptables -A FORWARD -i wg0 -o $WAN_IFACE -j ACCEPT
iptables -A FORWARD -i $WAN_IFACE -o wg0 -m state --state ESTABLISHED,RELATED -j ACCEPT

# NAT
iptables -t nat -A POSTROUTING -o $WAN_IFACE -j MASQUERADE

# Drop invalid
iptables -A INPUT -m state --state INVALID -j DROP
iptables -A FORWARD -m state --state INVALID -j DROP

# --- Start WireGuard ---
echo "Starting WireGuard..."
systemctl restart wg-quick@wg0 || wg-quick up wg0
systemctl enable wg-quick@wg0

# --- Generate QR code for mobile ---
echo ""
echo "=== Setup Complete ==="
echo ""
echo "Server public key: $SERVER_PUB"
echo "Client config: /opt/net-protect/client/net-protect.conf"
echo "Public IP: $PUBLIC_IP"
echo "Tor SOCKS: $PUBLIC_IP:9050 (from VPN clients)"
echo "DNS: 10.42.0.1 (DNS-over-TLS via Unbound)"
echo ""
echo "QR Code for mobile (scan with WireGuard app):"
qrencode -t ansiutf8 -l L /opt/net-protect/client/net-protect.conf
