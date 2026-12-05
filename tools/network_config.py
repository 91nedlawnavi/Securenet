"""WireGuard input and file operations shared by the provisioning tools."""
import base64
import configparser
import ipaddress
from pathlib import Path
import socket
import tempfile
from urllib.parse import urlsplit


def write_file(path, content, mode):
    """Replace a complete file on the same filesystem with its final permissions."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=path.parent) as directory:
        staged = Path(directory) / "new"
        staged.write_bytes(content if isinstance(content, bytes) else content.encode())
        staged.chmod(mode)
        staged.replace(path)


def valid_key(value):
    if not isinstance(value, str) or len(value) != 44:
        return False
    try:
        raw = base64.b64decode(value, validate=True)
    except ValueError:
        return False
    return len(raw) == 32 and any(raw) and base64.b64encode(raw).decode() == value


def client_profile(base):
    config = configparser.ConfigParser(interpolation=None)
    try:
        with (base / "client/net-protect.conf").open() as source:
            config.read_file(source)
        private = config["Interface"]["PrivateKey"]
        public = config["Peer"].get("PublicKey")
        endpoint = config["Peer"]["Endpoint"]
        sidecar = base / "client/server-public.key"
        if sidecar.exists():
            saved = sidecar.read_text().strip()
            if public and public != saved:
                raise SystemExit("The peer PublicKey and client/server-public.key differ.")
            public = saved
    except (OSError, configparser.Error, KeyError):
        raise SystemExit("Provide a complete client/net-protect.conf before configuring WireGuard.") from None
    if not valid_key(private) or not valid_key(public):
        raise SystemExit("Invalid WireGuard key in client/net-protect.conf.")
    return private, public, endpoint


def resolved_endpoint(value):
    """Resolve on the underlay, before requesting a guarded route to the peer."""
    if not isinstance(value, str) or any(char.isspace() for char in value):
        raise ValueError("Expected a WireGuard endpoint in HOST:PORT form.")
    parts = urlsplit("//" + value)
    if not parts.hostname or not parts.port or parts.username is not None or parts.path or parts.query or parts.fragment:
        raise ValueError("Expected a WireGuard endpoint in HOST:PORT form.")
    answers = socket.getaddrinfo(parts.hostname, parts.port, type=socket.SOCK_DGRAM)
    addresses = [ipaddress.ip_address(answer[4][0]) for answer in answers]
    if not addresses:
        raise ValueError("The WireGuard endpoint has no IP address.")
    address = next((ip for ip in addresses if ip.version == 4), addresses[0])
    host = f"[{address}]" if address.version == 6 else str(address)
    tailnet = (address in ipaddress.ip_network("100.64.0.0/10")
               or address in ipaddress.ip_network("fd7a:115c:a1e0::/48"))
    return f"{host}:{parts.port}", tailnet
