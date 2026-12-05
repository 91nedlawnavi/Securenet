"""Exercise the shipped guard against real sockets in private Linux namespaces."""
import json
from pathlib import Path
import shutil
import socket
import socketserver
import struct
import subprocess
import sys
import unittest


GUARD = Path(__file__).resolve().parents[1] / "configs/client-guard.py"
PEER = "198.51.100.1"


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        while data := self.request.recv(64):
            self.request.sendall(data)


def check(*args):
    return subprocess.check_output(args, text=True).strip()


def blocked():
    rows = json.loads(check("nft", "-j", "list", "counter", "inet", "net_protect_client", "blocked_output"))
    return next(row["counter"]["packets"] for row in rows["nftables"] if "counter" in row)


def exercise():
    # unshare gives this process private mount and network namespaces, including /run/netns.
    check("mount", "-t", "tmpfs", "tmpfs", "/run")
    check("ip", "netns", "add", "peer")
    check("ip", "link", "add", "uplink", "type", "veth", "peer", "name", "lan", "netns", "peer")
    check("ip", "addr", "add", "198.51.100.2/24", "dev", "uplink")
    check("ip", "link", "set", "uplink", "up")
    check("ip", "link", "set", "lo", "up")
    check("ip", "-n", "peer", "addr", "add", PEER + "/24", "dev", "lan")
    check("ip", "-n", "peer", "link", "set", "lan", "up")
    check("nft", "add", "table", "inet", "unrelated")
    check(GUARD, "check")
    server = subprocess.Popen(["ip", "netns", "exec", "peer", sys.executable, __file__, "--echo"],
                              stdout=subprocess.PIPE, text=True)
    try:
        port = int(server.stdout.readline())
        check(GUARD, "stealth")
        assert check(GUARD, "mode") == "stealth"
        with socket.create_connection((PEER, port), timeout=2) as direct:
            direct.sendall(b"before")
            assert direct.recv(64) == b"before"
            check(GUARD, "tor")
            assert check(GUARD, "mode") == "tor"
            before = blocked()
            try:
                direct.sendall(b"after")
                assert not direct.recv(64), "Pre-existing connection still carries direct traffic"
            except OSError:
                pass
            assert blocked() > before
        pre_up = subprocess.run([GUARD, "vpn-pre-up"], capture_output=True)
        assert pre_up.returncode != 0 and check(GUARD, "mode") == "tor"
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as dns, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as app:
            dns.settimeout(2)
            dns.bind(("127.0.0.1", 5353))
            app.sendto(b"query", (PEER, 53))
            assert dns.recv(64) == b"query"
        before = blocked()
        try:
            with socket.create_connection((PEER, 53), timeout=2):
                raise AssertionError("Unexpected TCP DNS connection")
        except OSError:
            pass
        assert blocked() > before
        with socket.socket() as trans:
            trans.settimeout(2)
            trans.bind(("127.0.0.1", 9040))
            trans.listen()
            with socket.create_connection((PEER, port), timeout=2) as app, trans.accept()[0] as accepted:
                original = accepted.getsockopt(socket.SOL_IP, 80, 16)  # Linux SO_ORIGINAL_DST
                assert socket.inet_ntoa(original[4:8]) == PEER
                assert struct.unpack("!H", original[2:4])[0] == port
                accepted.sendall(b"redirected")
                assert app.recv(64) == b"redirected"
        check(GUARD, "vpn")
        assert check(GUARD, "mode") == "vpn"
        before = blocked()
        try:
            with socket.create_connection((PEER, port), timeout=2):
                raise AssertionError("Direct connection succeeded with the VPN down")
        except OSError:
            pass
        assert blocked() > before
        check(GUARD, "off")
        check(GUARD, "off")
        assert check("nft", "list", "tables") == "table inet unrelated"
    finally:
        server.terminate()
        server.wait(timeout=5)


class FirewallTests(unittest.TestCase):
    def test_mode_transitions(self):
        if not all(shutil.which(cmd) for cmd in ("unshare", "ip", "nft", "mount", "tor")):
            self.skipTest("Linux network tools and Tor are required")
        isolate = ["unshare", "--user", "--map-root-user", "--net", "--mount", "--propagation", "private",
                   "--pid", "--fork", "--kill-child"]
        probe = subprocess.run([*isolate, "nft", "list", "tables"], capture_output=True)
        if probe.returncode:
            self.skipTest("Private user/network namespaces are unavailable")
        subprocess.run([*isolate, sys.executable, __file__, "--exercise"], check=True, timeout=40)


if __name__ == "__main__":
    if sys.argv[1:] == ["--echo"]:
        with socketserver.ThreadingTCPServer((PEER, 0), Echo) as server:
            print(server.server_address[1], flush=True)
            server.serve_forever()
    elif sys.argv[1:] == ["--exercise"]:
        exercise()
    else:
        unittest.main()
