# SecureNet

SecureNet is a Kali Linux command-line tool for switching between direct Wi-Fi, a WireGuard VPN through a Debian homelab, and Tor. It manages client firewall and DNS settings through nftables, NetworkManager, and systemd.

| Command | What it does |
| --- | --- |
| `securenet mode 1` | Uses the Wi-Fi network's internet connection directly. Generates a new local hostname and briefly reconnects active Wi-Fi on `wlan0` with a fresh MAC address each time you select it. Suppresses DHCP hostnames and filters unsolicited inbound traffic. |
| `securenet mode 2` | Routes IPv4 internet traffic and system DNS through the homelab WireGuard tunnel. In the Tailscale setup, WireGuard reaches the homelab over the tailnet. Homelab Unbound forwards DNS over TLS. |
| `securenet mode 3` | Brings down the homelab VPN, stops Tailscale, and configures nftables to send new eligible TCP connections and DNS queries through local Tor. The guard filters other traffic. |
| `securenet status` | Shows the current mode, service status, system DNS, and available firewall counters. |
| `securenet test` | Runs live connectivity and routing checks for the active mode. |
| `securenet off` | Brings down the VPN, removes the SecureNet firewall guard, and restores NetworkManager's resolver. |

Mode 1 rotates local identifiers. Websites still see your public IP and can recognize your browser or signed-in account. Wi-Fi profiles use a random MAC when they next connect if `wlan0` is disconnected when you select mode 1.

`securenet browser` starts a browser using the local Tor service. It prefers an existing Tor Browser installation and can fall back to Chromium with a temporary profile. The live checks cover selected traffic only. Some failed VPN and Tor activations fall back to direct Wi-Fi with inbound filtering. Close active network applications before switching if you need them to establish new connections under the new mode.

## Deployment

These scripts target a Kali client with NetworkManager, systemd, nftables, Tor, WireGuard tools, and Tailscale for the tailnet setup. The client checks assume Wi-Fi on `wlan0`. The Debian homelab setup assumes WireGuard on `wg0`, Unbound, iptables, and uplink `eno1`. The VPN addresses are `10.42.0.1` on the homelab and `10.42.0.2` on the client. The client checks also use `ip`, `ping`, `dig`, and `curl`.

1. On the homelab, create `tools/server-peer.json` from [the peer example](tools/server-peer.json.example) and set the client public key. For a new homelab, run `sudo python3 tools/configure-server.py`. It refuses to replace an existing WireGuard server configuration.
2. On the client, create `client/net-protect.conf` from [the WireGuard example](client/net-protect.conf.example) and fill in the client private key, server public key, and homelab endpoint. Put the server public key in `client/server-public.key` as well. Keep the client profile readable only by its owner.
3. From the client checkout, run `sudo python3 tools/backup-network.py` before running `sudo python3 tools/configure-client.py`. The installer updates system files and restarts services. Re-run it explicitly to deploy changes from the checkout.
4. Use `securenet status` and `securenet test` on the installed client to check the active mode.

`sudo python3 tools/probe-wireguard.py` tests the endpoint in the local client profile in a temporary network namespace. It also accepts one or more explicit endpoints as arguments. The client installer uses a successful endpoint recorded in `probe-result.json` when present.

The older `setup.sh` and `deploy.sh` scripts are retained for reference. They generate fresh keys and can replace existing settings. The Python configure scripts are the entry points for the three-mode setup.

## Repository

- [securenet](securenet) switches modes and verifies the live client.
- [configs/](configs/) contains the client guard and the NetworkManager, Tor, and homelab configuration.
- [tools/](tools/) contains the provisioning, backup, audit, and validation scripts.

The private Git repository tracks source code and example configuration. Live WireGuard profiles and keys, endpoint probe output, QR codes, and historical audit reports stay in the local checkout. Backups go under `/var/backups/net-protect/`.
