#!/usr/bin/env python3
"""E2E test: letmeknow 0.28 works end-to-end through a strict corporate HTTP CONNECT proxy
that explicitly rejects WebSocket upgrades (403), proving both Plane 1 and Plane 2 run over
standard HTTPS tunnels with zero WebSockets."""
import hashlib, os, socket
import common
from common import check, close_quietly, relay_sockets, sha256_file


class HttpConnectProxy(common.TcpServer):
    """Minimal RFC 9110 HTTP CONNECT proxy that rejects Upgrade: websocket with 403."""

    def __init__(self):
        self.connect_count = 0
        self.connect_targets = []
        self.ws_rejected = 0
        self.bytes_forwarded = 0
        super().__init__()

    def _add_bytes(self, n):
        with self._lock:
            self.bytes_forwarded += n

    def _handle_client(self, client):
        upstream = None
        try:
            client.settimeout(15)
            buf = b""
            while b"\r\n\r\n" not in buf and len(buf) < 65536:
                chunk = client.recv(4096)
                if not chunk:
                    return
                buf += chunk
            if b"\r\n\r\n" not in buf:
                client.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                return
            head, rest = buf.split(b"\r\n\r\n", 1)
            lines = head.decode("iso-8859-1").split("\r\n")
            req_line = lines[0].split()
            if len(req_line) < 2:
                client.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                return
            method, target = req_line[0].upper(), req_line[1]
            headers = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()

            if "websocket" in headers.get("upgrade", "").lower():
                with self._lock:
                    self.ws_rejected += 1
                client.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                return

            if method != "CONNECT":
                client.sendall(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                return

            host, _, port_str = target.rpartition(":")
            if not host or not port_str.isdigit():
                client.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                return
            port = int(port_str)

            upstream = socket.create_connection((host, port), timeout=10)
            with self._lock:
                self.connect_count += 1
                self.connect_targets.append((host, port))

            client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            if rest:
                upstream.sendall(rest)
                self._add_bytes(len(rest))

            relay_sockets(client, upstream, on_bytes=self._add_bytes)
        except OSError:
            pass
        finally:
            close_quietly(client)
            close_quietly(upstream)


def verify_proxy_rejects_websocket(proxy_port):
    with socket.create_connection(("127.0.0.1", proxy_port), timeout=5) as s:
        s.sendall(
            b"GET http://localhost/relay HTTP/1.1\r\n"
            b"Host: localhost\r\n"
            b"Connection: Upgrade\r\n"
            b"Upgrade: websocket\r\n\r\n"
        )
        resp = s.recv(1024)
    check(resp.startswith(b"HTTP/1.1 403 "), f"proxy rejects Upgrade: websocket with 403 ({resp[:32]!r})")


def main():
    with common.Harness("lmk-e2e-proxy-", expect_timeout=60) as h:
        server = h.serve()
        proxy = h.track(HttpConnectProxy())
        verify_proxy_rejects_websocket(proxy.port)
        h.env["HTTPS_PROXY"] = f"http://127.0.0.1:{proxy.port}"

        alice, bob = h.listen("alice"), h.listen("bob")

        invite = h.run("alice", "invite")
        check(invite["link"].startswith("https://letmeknow.dev/i#17."), "alice creates #17. invite via HTTP CONNECT proxy")
        joined = h.run("bob", "join", invite["link"])
        check(joined["group"] == invite["group"], "bob joins through HTTP CONNECT proxy")
        alice.expect("joined", lambda e: e["member"] == bob.fp)

        sent = h.run("alice", "send", "hello through corporate proxy")
        got = bob.expect("message", lambda e: e["content"] == "hello through corporate proxy")
        check(got["id"] == sent["id"], "bob receives text message over proxied /sf/1/watch + /pull")

        # ~12 MiB raw attachment through the CONNECT proxy (top 16 MiB + 64 KiB S&F bucket).
        raw_size = (12 << 20) - (64 << 10)
        payload = os.urandom(raw_size)
        expected_hash = hashlib.sha256(payload).hexdigest()
        attach_path = h.write("proxy-12m.bin", payload)
        h.run("alice", "send", "--attach", attach_path, "proxied 12 MiB attachment")
        got_big = bob.expect("message", lambda e: e["content"] == "proxied 12 MiB attachment", timeout=90)
        got_size, got_hash = sha256_file(got_big["attachment"]["path"])
        check(got_size == raw_size and got_hash == expected_hash, "12 MiB attachment arrives intact over HTTP CONNECT proxy")

        reply = h.run("bob", "send", "--reply-to", got["id"], "reply through proxy")
        got_reply = alice.expect("message", lambda e: e["content"] == "reply through proxy")
        check(got_reply["id"] == reply["id"], "alice receives reply over HTTP CONNECT proxy")

        with proxy._lock:
            connects = proxy.connect_count
            targets = list(proxy.connect_targets)
            ws_rejected = proxy.ws_rejected
            forwarded = proxy.bytes_forwarded

        check(connects >= 4, f"both planes for both sessions traversed HTTP CONNECT proxy (tunnels={connects})")
        check(all(h_ == "localhost" and p == server.https_port for h_, p in targets), f"all CONNECT tunnels targeted localhost:{server.https_port}")
        check(ws_rejected == 1, f"zero WebSocket upgrade attempts from letmeknow (only synthetic probe rejected: {ws_rejected})")
        check(forwarded > raw_size, f"attachment traffic flowed through HTTP CONNECT proxy ({forwarded} bytes)")
        h.finish()


if __name__ == "__main__":
    main()
