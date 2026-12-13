"""Authoritative DNS and HTTPS fixtures for the isolated VMware segment."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import socket
from socketserver import BaseRequestHandler, StreamRequestHandler, ThreadingTCPServer, UDPServer
import ssl
import struct
from threading import Thread


class DnsHandler(BaseRequestHandler):
    def handle(self):
        query, sock = self.request
        if len(query) < 17:
            return
        identifier, flags, questions, _, _, _ = struct.unpack_from("!6H", query)
        if flags & 0xF800 or questions != 1:
            return
        labels = []
        offset = 12
        while offset < len(query) and 0 < query[offset] <= 63:
            length = query[offset]
            offset += 1
            labels.append(query[offset : offset + length].lower())
            offset += length
        if offset + 5 > len(query) or query[offset] != 0:
            return
        qtype, qclass = struct.unpack_from("!2H", query, offset + 1)
        if qclass != 1:
            return

        name = b".".join(labels)
        address = None
        if name == b"vpn.commutator.test":
            address = "172.23.88.1"
        elif name.startswith(b"known-alias-") and name.endswith(b".work.direct.commutator.test"):
            address = "198.51.100.36"
        elif name == b"work.direct.commutator.test" or name.endswith(b".work.direct.commutator.test"):
            address = "198.51.100.22"
        elif name == b"direct.commutator.test" or name.endswith(b".direct.commutator.test"):
            address = "198.51.100.21"
        elif name.startswith(b"conflict-third-") and name.endswith(b".third.commutator.test"):
            address = "198.51.100.20"
        elif name.startswith((b"outage-alias-", b"restored-alias-")) and name.endswith(b".third.commutator.test"):
            address = "198.51.100.36"
        elif name.endswith(b".server.commutator.test"):
            address = "198.51.100.33"
        elif name == b"third.commutator.test" or name.endswith(b".third.commutator.test"):
            address = "198.51.100.23"
        elif name == b"site.commutator.test" or name.endswith(b".site.commutator.test"):
            address = "198.51.100.20"
        reply_flags = 0x8480 | (flags & 0x0100)
        if address is None:
            reply_flags |= 3  # NXDOMAIN
        answer = b""
        if address and qtype == 1:
            answer = struct.pack("!HHHIH", 0xC00C, 1, 1, 0, 4) + socket.inet_aton(address)
        header = struct.pack("!6H", identifier, reply_flags, 1, int(bool(answer)), 0, 0)
        sock.sendto(header + query[12 : offset + 5] + answer, self.client_address)


class SiteHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"commutator-stand\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

class IPv6Dns(UDPServer):
    address_family = socket.AF_INET6


class TcpDns(StreamRequestHandler):
    def handle(self):
        size = self.rfile.read(2)
        if len(size) != 2:
            return
        query = self.rfile.read(struct.unpack("!H", size)[0])
        DnsHandler((query, self), self.client_address, self.server)

    def sendto(self, reply, _):
        self.wfile.write(struct.pack("!H", len(reply)) + reply)


class TcpDnsServer(ThreadingTCPServer):
    allow_reuse_address = True


class IPv6Site(ThreadingHTTPServer):
    address_family = socket.AF_INET6


class Echo(StreamRequestHandler):
    def handle(self):
        for line in self.rfile:
            self.wfile.write(line)


if __name__ == "__main__":
    servers = [UDPServer((address, 53), DnsHandler) for address in ("172.23.88.1", "10.84.0.1", "10.85.0.1", "10.86.0.1")]
    servers.append(IPv6Dns(("2001:db8:88::1", 53), DnsHandler))
    servers.append(TcpDnsServer(("172.23.88.1", 53), TcpDns))
    for server in servers:
        Thread(target=server.serve_forever, daemon=True).start()
    echo = ThreadingTCPServer(("198.51.100.25", 8443), Echo)
    Thread(target=echo.serve_forever, daemon=True).start()
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain("website.crt", "website.key")
    sites = [ThreadingHTTPServer(("198.51.100." + str(last), 443), SiteHandler) for last in (20, 21, 22, 23, 25, 33, 34, 35, 36)]
    sites.append(IPv6Site(("2001:db8:88::20", 443), SiteHandler))
    for site in sites:
        site.socket = tls.wrap_socket(site.socket, server_side=True)
    for site in sites[:-1]:
        Thread(target=site.serve_forever, daemon=True).start()
    sites[-1].serve_forever()
