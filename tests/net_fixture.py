"""Private-network acceptance fixture; never connects to a VPN provider."""
import http.server
import ipaddress
import json
from pathlib import Path
import socket
import socketserver
import struct
import subprocess
import sys
import threading
import time
import urllib.request

sys.path.insert(0, "/opt/vpn")
from network import Firewall


def run(*args, input=None):
    return subprocess.run(args, input=input, text=True, capture_output=True, check=True).stdout.strip()


def keys():
    path = Path("/tmp/fixture-key")
    path.write_text(run("wg", "genkey") + "\n")
    path.chmod(0o600)
    return run("wg", "pubkey", input=path.read_text())


class HTTP(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = self.client_address[0].encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class Echo(socketserver.StreamRequestHandler):
    def handle(self):
        while line := self.rfile.readline():
            self.wfile.write(line)
            self.wfile.flush()


class DNS(socketserver.BaseRequestHandler):
    def handle(self):
        request, sock = self.request
        # A response with the original question and one fixed IPv4 answer.
        if len(request) >= 12:
            answer = request[:2] + b"\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00" + request[12:]
            answer += b"\xc0\x0c\x00\x01\x00\x01" + struct.pack("!IH", 60, 4) + socket.inet_aton("192.0.2.77")
            sock.sendto(answer, self.client_address)


class TCP(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class TCP6(TCP):
    address_family = socket.AF_INET6


def serve(server):
    threading.Thread(target=server.serve_forever, daemon=True).start()


def request(url):
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(url, timeout=2) as response:
            return {"ok": True, "body": response.read(256).decode()}
    except Exception as error:
        return {"ok": False, "error_type": type(error).__name__}


def dns(server, name):
    query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    query += b"".join(bytes([len(label)]) + label.encode() for label in name.split("."))
    query += b"\x00\x00\x01\x00\x01"
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(2)
            sock.sendto(query, (server, 53))
            answer = sock.recv(2048)
        return {"ok": answer[:2] == query[:2] and len(answer) > len(query), "bytes": len(answer)}
    except Exception as error:
        return {"ok": False, "error_type": type(error).__name__}


def persistent():
    try:
        with socket.create_connection(("10.77.0.1", 8080), timeout=3) as sock:
            sock.sendall(b"before\n")
            before = sock.recv(128) == b"before\n"
            print(json.dumps({"established": before}), flush=True)
            # Host sends one line only after closing the firewall gate.
            sys.stdin.readline()
            sock.settimeout(2)
            sock.sendall(b"after\n")
            try:
                after = sock.recv(128) == b"after\n"
            except (TimeoutError, OSError):
                after = False
            return {"before": before, "after": after}
    except Exception as error:
        return {"before": False, "after": False, "error_type": type(error).__name__}


def main():
    command, *args = sys.argv[1:]
    if command == "serve-peer":
        public = keys()
        run("ip", "link", "add", "wg0", "type", "wireguard")
        run("wg", "set", "wg0", "private-key", "/tmp/fixture-key", "listen-port", "51821")
        run("ip", "address", "add", "10.77.0.1/24", "dev", "wg0")
        run("ip", "link", "set", "wg0", "up")
        serve(http.server.ThreadingHTTPServer(("0.0.0.0", 443), HTTP))
        serve(TCP(("0.0.0.0", 8080), Echo))
        serve(socketserver.ThreadingUDPServer(("0.0.0.0", 53), DNS))
        Path("/tmp/fixture-public").write_text(public)
        while True:
            time.sleep(10)
    if command == "serve-gateway":
        if not "::1" in run("ip", "-6", "address", "show", "dev", "lo"):
            run("ip", "-6", "address", "add", "::1/128", "dev", "lo")
        serve(TCP6(("::1", 8081), Echo))
        Path("/tmp/fixture-ready").touch()
        while True:
            time.sleep(10)
    if command == "init-gateway":
        peer_ip, peer_public = args
        ipaddress.IPv4Address(peer_ip)
        public = keys()
        firewall = Firewall()
        firewall.initialize()
        firewall.preflight()
        run("ip", "link", "add", "mvpn-fixture", "type", "wireguard")
        run("wg", "set", "mvpn-fixture", "private-key", "/tmp/fixture-key", "fwmark", "51820",
            "peer", peer_public, "allowed-ips", "0.0.0.0/0", "endpoint", peer_ip + ":51821")
        run("ip", "address", "add", "10.77.0.2/24", "dev", "mvpn-fixture")
        firewall.candidate("mvpn-fixture", (peer_ip, 51821))
        run("ip", "link", "set", "mvpn-fixture", "up")
        run("ip", "route", "replace", "default", "dev", "mvpn-fixture", "metric", "10", "table", "51820")
        return {"public_key": public}
    if command == "http":
        return request(args[0])
    if command == "dns":
        return dns(*args)
    if command == "ipv6":
        try:
            with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as sock:
                sock.settimeout(2)
                sock.connect(("::1", 8081))
                sock.sendall(b"ipv6\n")
                return {"ok": sock.recv(128) == b"ipv6\n"}
        except Exception as error:
            return {"ok": False, "error_type": type(error).__name__}
    if command == "persistent":
        return persistent()
    if command == "allow":
        Firewall().allow("mvpn-fixture", int(args[0]))
    elif command == "block":
        Firewall().block()
    elif command == "reinitialize":
        Firewall().initialize()
    elif command == "handshake":
        raw = run("wg", "show", "mvpn-fixture", "latest-handshakes")
        return {"handshake": any(int(line.split()[-1]) > 0 for line in raw.splitlines())}
    elif command == "ready":
        return {"ready": Firewall().ready()}
    else:
        raise ValueError("unknown fixture command")
    return {"ok": True}


if __name__ == "__main__":
    print(json.dumps(main()), flush=True)
