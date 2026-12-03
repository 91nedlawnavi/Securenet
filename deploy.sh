#!/bin/bash
# Deploy script for WireGuard VPN on Debian/Ubuntu homelab
# Run from the homelab machine (not the client laptop)

set -e

if [ "${1:-}" != "--force-legacy" ]; then
    echo "ERROR: deploy.sh is an obsolete legacy script that overwrites WireGuard keys and writes secrets to /tmp." >&2
    echo "Use 'sudo python3 tools/configure-server.py' (homelab) or 'sudo python3 tools/configure-client.py' (Kali) instead." >&2
    exit 1
fi

echo "=== Net-Protect WireGuard Deployment ==="

# --- Check root/sudo ---
if [ "$EUID" -ne 0 ]; then
    echo "Please run as root: sudo $0"
    exit 1
fi

# --- Install dependencies ---
apt-get update -qq
apt-get install -y -qq wireguard qrencode iptables resolvconf

# --- Enable IP forwarding ---
sysctl -w net.ipv4.ip_forward=1
grep -q "^net.ipv4.ip_forward" /etc/sysctl.conf \
    && sed -i 's/^net.ipv4.ip_forward.*/net.ipv4.ip_forward=1/' /etc/sysctl.conf \
    || echo "net.ipv4.ip_forward=1" >> /etc/sysctl.conf

# --- Detect primary WAN interface ---
WAN_IFACE=$(ip route show default | head -1 | awk '{print $5}')
echo "Detected WAN interface: $WAN_IFACE"

# --- Generate keys ---
mkdir -p /etc/wireguard
chmod 700 /etc/wireguard

wg genkey | tee /etc/wireguard/server_private.key | wg pubkey > /etc/wireguard/server_public.key
SERVER_PRIV=$(cat /etc/wireguard/server_private.key)
SERVER_PUB=$(cat /etc/wireguard/server_public.key)

wg genkey | tee /tmp/client_private.key | wg pubkey > /tmp/client_public.key
CLIENT_PRIV=$(cat /tmp/client_private.key)
CLIENT_PUB=$(cat /tmp/client_public.key)

chmod 600 /etc/wireguard/server_private.key /tmp/client_private.key

# --- Write server config ---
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
mkdir -p /opt/net-protect/client
cat > /opt/net-protect/client/net-protect.conf <<EOF
[Interface]
Address = 10.42.0.2/32
PrivateKey = $CLIENT_PRIV
DNS = 1.1.1.1, 8.8.8.8

[Peer]
PublicKey = $SERVER_PUB
Endpoint = $(curl -s https://api.ipify.org):51820
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
EOF

chmod 600 /opt/net-protect/client/net-protect.conf

# --- Enable on boot ---
systemctl enable wg-quick@wg0

# --- Start server ---
systemctl restart wg-quick@wg0

echo ""
echo "=== Deployment Complete ==="
echo "Server public key: $SERVER_PUB"
echo "Client config saved to: /opt/net-protect/client/net-protect.conf"
echo ""
echo "Port 51820/UDP must be forwarded on your router to this machine's IP."
echo "Your public IP: $(curl -s https://api.ipify.org)"
echo ""
echo "QR Code for mobile setup:"
qrencode -t ansiutf8 -l L /opt/net-protect/client/net-protect.conf
