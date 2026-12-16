# Securenet

Securenet is a Kali Linux command-line tool for switching between direct Wi-Fi, a WireGuard VPN through a Debian homelab, and Tor. It manages client firewall and DNS settings through nftables, NetworkManager, and systemd.

Securenet is free and open source under the [MIT License](LICENSE). Bug reports, documentation improvements, and code contributions are welcome. See [Contributing](CONTRIBUTING.md) to get started.

| Command | What it does |
| --- | --- |
| `securenet mode 1` | Uses the network's internet connection directly. Generates a new local hostname and reconnects active NetworkManager Wi-Fi profiles with fresh MAC addresses. Suppresses DHCP hostnames and filters unsolicited inbound traffic. |
| `securenet mode 2` | Routes IPv4 internet traffic and system DNS through the homelab WireGuard tunnel. In the Tailscale setup, WireGuard reaches the homelab over the tailnet. Homelab Unbound forwards DNS over TLS. |
| `securenet mode 3` | Arms the Tor firewall, brings down the homelab VPN, stops Tailscale, and sends eligible IPv4 TCP connections and UDP DNS queries through local Tor. Existing direct internet connections lose access. |
| `securenet status` | Shows the current mode, service status, system DNS, and available firewall counters. |
| `securenet test` | Runs live connectivity and routing checks for the active mode. |
| `securenet off` | Brings down the VPN, removes the Securenet firewall guard, and restores NetworkManager's resolver. |

Mode 1 rotates the Wi-Fi MAC and hostname. Your router may issue a different local IP when Wi-Fi reconnects. Websites still see the public IP your network gives you. Securenet waits for Wi-Fi to reconnect and checks that the MAC changed before reporting success. Disconnected Wi-Fi profiles pick up MAC randomization on their next connection.

Modes 2 and 3 arm the firewall before changing the network. A failed activation leaves the selected guard in place. Use `securenet test` to recheck connectivity or select `securenet mode 1` or `securenet off` to return to a direct connection. Reopen connections after switching modes.

Mode 3 allows up to two minutes for DNS and transparent HTTPS verification once Tor is running. It reports DNS, curl, and Tor Project response errors separately. A passing HTTPS check requires Tor Project to recognize the exit. NetworkManager publishes the Tor resolver using a runtime override that expires on reboot. The mode firewall also lasts for the current boot.

`securenet browser` verifies Mode 3 before launching Tor Browser as the desktop user. It preserves existing browser preferences and can fall back to Chromium with a temporary profile.

## Deployment

These scripts target a Kali client with NetworkManager, systemd, nftables, Tor, WireGuard tools, and Tailscale for a tailnet peer. The client checks also use `ip`, `ping`, `dig`, and `curl`. The Debian homelab setup uses WireGuard on `wg0`, Unbound, iptables, and uplink `eno1`. The VPN addresses are `10.42.0.1` on the homelab and `10.42.0.2` on the client.

1. On the homelab, create `tools/server-peer.json` from [the peer example](tools/server-peer.json.example) and set the client public key. Run `sudo python3 tools/configure-server.py`. A retry reuses the existing identity and stops if the saved keys or `wg0.conf` conflict.
2. On the client, create `client/net-protect.conf` from [the WireGuard example](client/net-protect.conf.example) and fill in the client private key, server public key, and homelab endpoint. Restrict the file to its owner with `chmod 600 client/net-protect.conf`. If you have an older `client/server-public.key` file, its contents must match the profile's peer public key.
3. From the client checkout, run `sudo python3 tools/backup-network.py` before running `sudo python3 tools/configure-client.py`. The installer updates system files and restarts services. Re-run it explicitly to deploy changes from the checkout.
4. Use `securenet status` and `securenet test` on the installed client to check the active mode.

`sudo python3 tools/probe-wireguard.py` tests the configured peer in a temporary network namespace. It also accepts explicit endpoints. The installer can reuse a successful probe for the same profile and peer. It resolves the endpoint hostname during installation so the guard can bring up WireGuard before tunnel DNS is available. Re-run the installer if the peer's hostname moves to a new IP.

The older `setup.sh` and `deploy.sh` scripts are retained for reference. They generate fresh keys and can replace existing settings. The Python configure scripts are the entry points for the three-mode setup.

## Verification

Run `python3 -m unittest discover -s tests -v` from the checkout. The firewall regression test uses isolated Linux user and network namespaces and checks established TCP connections, DNS redirection, transparent TCP, and tunnel loss. It skips when the required tools or namespace permissions are unavailable.

On the installed client, `sudo python3 tools/validate-client.py tor` runs a live mode switch and captures outbound traffic on the uplink. The validator also accepts `vpn` and `stealth`. It restores the starting guard mode and schedules a recovery timer before switching. With Mode 2 active, `sudo python3 tools/validate-reconnect.py` exercises a Wi-Fi disconnect and reconnect with the VPN guard armed.

## Repository

- [securenet](securenet) switches modes and verifies the live client.
- [configs/](configs/) contains the client guard and the NetworkManager, Tor, and homelab configuration.
- [tools/](tools/) contains the provisioning, backup, audit, and validation scripts.

The repository tracks source code and example configuration. Live WireGuard profiles and keys, endpoint probe output, QR codes, and audit reports stay local. Backups go under `/var/backups/net-protect/`.
