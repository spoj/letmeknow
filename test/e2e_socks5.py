#!/usr/bin/env python3
"""E2E test: letmeknow 0.28 over Tor / SOCKS5h (`--proxy socks5h://...`).
Verifies:
  1. Every SOCKS5 CONNECT uses ATYP=0x03 (remote DNS, zero local DNS leaks).
  2. Credential-less `socks5h://` injects distinct random RFC 1929 usernames (`lmk-p1-*` and
     `lmk-p2-*`) so Tor's `IsolateSOCKSAuth` isolates Plane 1 and Plane 2 onto separate circuits.
  3. Fail-closed CLI/env rejection of DNS-leaking (`socks5://`, `socks4://`), non-isolating (`socks4a://`), and invalid proxy URLs."""
import socket, struct, subprocess
import common
from common import check, close_quietly, relay_sockets


def recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("unexpected EOF on SOCKS5 stream")
        buf.extend(chunk)
    return bytes(buf)


class Socks5Server(common.TcpServer):
    """RFC 1928 / RFC 1929 SOCKS5 server that records credentials and enforces ATYP=0x03 (domain only)."""

    def __init__(self):
        self.auths = set()
        self.requests = []
        self.atyp_violations = []
        super().__init__()

    def _handle_client(self, client):
        upstream = None
        try:
            client.settimeout(15)
            ver, nmethods = recv_exact(client, 2)
            if ver != 0x05:
                return
            methods = recv_exact(client, nmethods)

            # Prefer RFC 1929 username/password auth (0x02) when offered so we capture isolation credentials;
            # also support no-auth (0x00).
            if 0x02 in methods:
                client.sendall(b"\x05\x02")
                if recv_exact(client, 1)[0] != 0x01:
                    client.sendall(b"\x01\x01")
                    return
                uname = recv_exact(client, recv_exact(client, 1)[0]).decode("utf-8", errors="replace")
                passwd = recv_exact(client, recv_exact(client, 1)[0]).decode("utf-8", errors="replace")
                with self._lock:
                    self.auths.add((uname, passwd))
                client.sendall(b"\x01\x00")
            elif 0x00 in methods:
                client.sendall(b"\x05\x00")
            else:
                client.sendall(b"\x05\xff")
                return

            ver, cmd, _rsv, atyp = recv_exact(client, 4)
            if ver != 0x05 or cmd != 0x01:
                client.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
                return

            if atyp == 0x03:
                host = recv_exact(client, recv_exact(client, 1)[0]).decode("utf-8")
                port = struct.unpack("!H", recv_exact(client, 2))[0]
            elif atyp in (0x01, 0x04):
                af, size = (socket.AF_INET, 4) if atyp == 0x01 else (socket.AF_INET6, 16)
                host = socket.inet_ntop(af, recv_exact(client, size))
                port = struct.unpack("!H", recv_exact(client, 2))[0]
                with self._lock:
                    self.atyp_violations.append((atyp, host, port))
                client.sendall(b"\x05\x02\x00\x01\x00\x00\x00\x00\x00\x00")
                return
            else:
                with self._lock:
                    self.atyp_violations.append((atyp, "unknown", 0))
                client.sendall(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
                return

            with self._lock:
                self.requests.append((atyp, host, port))

            upstream = socket.create_connection((host, port), timeout=10)
            bind_port = upstream.getsockname()[1]
            client.sendall(b"\x05\x00\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", bind_port))
            relay_sockets(client, upstream)
        except (OSError, EOFError):
            pass
        finally:
            close_quietly(client)
            close_quietly(upstream)


def test_fail_closed_proxy_rejections(h, socks_port):
    bad_cases = [
        ("socks5:// DNS-leaking CLI flag", ["--proxy", f"socks5://127.0.0.1:{socks_port}", "listen"], {}, "socks5h://"),
        ("socks4:// DNS-leaking CLI flag", ["--proxy", f"socks4://127.0.0.1:{socks_port}", "listen"], {}, "socks5h://"),
        ("socks4a:// non-isolating CLI flag", ["--proxy", f"socks4a://127.0.0.1:{socks_port}", "listen"], {}, "socks5h://"),
        ("malformed --proxy URL", ["--proxy", "not-a-url", "listen"], {}, None),
        ("socks5:// DNS-leaking HTTPS_PROXY env", ["listen"], {"HTTPS_PROXY": f"socks5://127.0.0.1:{socks_port}"}, "socks5h://"),
        ("socks4a:// non-isolating HTTPS_PROXY env", ["listen"], {"HTTPS_PROXY": f"socks4a://127.0.0.1:{socks_port}"}, "socks5h://"),
    ]
    for idx, (label, extra_args, extra_env, expected_hint) in enumerate(bad_cases):
        env = {**h.env, **extra_env, "LETMEKNOW_HOME": h.home(f"bad-{idx}")}
        res = subprocess.run(
            [h.bin, *extra_args],
            env=env, capture_output=True, text=True, encoding="utf-8", timeout=15,
        )
        hint_ok = expected_hint is None or expected_hint in res.stderr
        check(
            res.returncode != 0 and hint_ok,
            f"fail-closed rejects {label} (exit={res.returncode}, stderr={res.stderr.strip()!r})",
        )


def main():
    with common.Harness("lmk-e2e-socks5-", expect_timeout=60) as h:
        server = h.serve()
        socks = h.track(Socks5Server())

        # Fail-closed CLI and env proxy validation checks.
        test_fail_closed_proxy_rejections(h, socks.port)

        proxy_args = ("--proxy", f"socks5h://127.0.0.1:{socks.port}")
        alice, bob = h.listen("alice", extra_args=proxy_args), h.listen("bob", extra_args=proxy_args)

        invite = h.run("alice", "invite")
        check(invite["link"].startswith("https://letmeknow.dev/i#17."), "alice creates #17. invite over socks5h://")
        joined = h.run("bob", "join", invite["link"])
        check(joined["group"] == invite["group"], "bob joins over socks5h://")
        alice.expect("joined", lambda e: e["member"] == bob.fp)

        sent = h.run("alice", "send", "hello over tor socks5h")
        got = bob.expect("message", lambda e: e["content"] == "hello over tor socks5h")
        check(got["id"] == sent["id"], "bob receives message over socks5h://")

        attach_path = h.write("tor-note.txt", b"onion-safe-payload")
        h.run("alice", "send", "--attach", attach_path, "tor attachment")
        got_att = bob.expect("message", lambda e: e["content"] == "tor attachment")
        with open(got_att["attachment"]["path"], "rb") as f:
            check(f.read() == b"onion-safe-payload", "attachment arrives intact over socks5h://")

        reply = h.run("bob", "send", "--reply-to", got["id"], "reply over socks5h")
        got_reply = alice.expect("message", lambda e: e["content"] == "reply over socks5h")
        check(got_reply["id"] == reply["id"], "alice receives reply over socks5h://")

        with socks._lock:
            auths = set(socks.auths)
            requests = list(socks.requests)
            violations = list(socks.atyp_violations)

        check(len(violations) == 0, f"zero IPv4/IPv6 ATYP DNS-leak requests (violations={violations})")
        check(len(requests) >= 4, f"both planes for both sessions traversed SOCKS5h (requests={len(requests)})")
        check(
            all(atyp == 0x03 and host == "localhost" and port == server.https_port for atyp, host, port in requests),
            f"every SOCKS5 CONNECT used ATYP=0x03 domain 'localhost:{server.https_port}' ({requests})",
        )

        p1_users = {u for u, _ in auths if u.startswith("lmk-p1-")}
        p2_users = {u for u, _ in auths if u.startswith("lmk-p2-")}
        check(len(p1_users) >= 2, f"Plane 1 presented distinct random SOCKS5 auth usernames ({sorted(p1_users)})")
        check(len(p2_users) >= 2, f"Plane 2 presented distinct random SOCKS5 auth usernames ({sorted(p2_users)})")
        check(p1_users.isdisjoint(p2_users), "Plane 1 and Plane 2 SOCKS5 usernames are strictly disjoint (IsolateSOCKSAuth)")
        h.finish()


if __name__ == "__main__":
    main()
