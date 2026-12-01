#!/usr/bin/env python3
"""E2E test: letmeknow 0.28 over Tor / SOCKS5h (`--proxy socks5h://...`).
Verifies:
  1. Every SOCKS5 CONNECT uses ATYP=0x03 (remote DNS, zero local DNS leaks).
  2. Credential-less `socks5h://` injects distinct random RFC 1929 usernames (`lmk-p1-*` and
     `lmk-p2-*`) so Tor's `IsolateSOCKSAuth` isolates Plane 1 and Plane 2 onto separate circuits.
  3. Fail-closed CLI/env rejection of DNS-leaking (`socks5://`, `socks4://`), non-isolating (`socks4a://`), and invalid proxy URLs."""
import io, json, os, queue, shutil, socket, struct, subprocess, sys, tempfile, threading, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.environ.get("LMK_E2E_BIN") or os.path.join(
    ROOT,
    os.environ.get("CARGO_TARGET_DIR", "target"),
    "debug",
    "letmeknow" + (".exe" if os.name == "nt" else ""),
)
TMP = tempfile.mkdtemp(prefix="lmk-e2e-socks5-")

STRIP_ENV = (
    "HTTP_PROXY", "http_proxy",
    "HTTPS_PROXY", "https_proxy",
    "ALL_PROXY", "all_proxy",
    "NO_PROXY", "no_proxy",
    "LETMEKNOW_PROXY",
    "LETMEKNOW_SESSION",
)
BASE_ENV = {k: v for k, v in os.environ.items() if k not in STRIP_ENV}
CLIENT_ENV = {**BASE_ENV, "LETMEKNOW_ALLOW_LOCAL_CARRIER": "1"}
FPS = {}


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp:
        tcp.bind(("127.0.0.1", 0))
        return tcp.getsockname()[1]


def check(condition, message):
    if not condition:
        sys.exit(f"FAIL: {message}")
    print(f"ok - {message}")


def home(name):
    return os.path.join(TMP, name)


def recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("unexpected EOF on SOCKS5 stream")
        buf.extend(chunk)
    return bytes(buf)


class Socks5Server:
    """RFC 1928 / RFC 1929 SOCKS5 server that records credentials and enforces ATYP=0x03 (domain only)."""

    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.sock.listen(128)
        self.sock.settimeout(0.5)
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self.auths = set()
        self.requests = []
        self.atyp_violations = []
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()

    def _accept_loop(self):
        while not self._stop.is_set():
            try:
                client, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_client, args=(client,), daemon=True).start()

    def _pipe(self, src, dst):
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                dst.sendall(data)
        except OSError:
            pass
        finally:
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass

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
                auth_ver = recv_exact(client, 1)[0]
                if auth_ver != 0x01:
                    client.sendall(b"\x01\x01")
                    return
                ulen = recv_exact(client, 1)[0]
                uname = recv_exact(client, ulen).decode("utf-8", errors="replace")
                plen = recv_exact(client, 1)[0]
                passwd = recv_exact(client, plen).decode("utf-8", errors="replace")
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
                dlen = recv_exact(client, 1)[0]
                host = recv_exact(client, dlen).decode("utf-8")
                port = struct.unpack("!H", recv_exact(client, 2))[0]
            elif atyp == 0x01:
                host = socket.inet_ntop(socket.AF_INET, recv_exact(client, 4))
                port = struct.unpack("!H", recv_exact(client, 2))[0]
                with self._lock:
                    self.atyp_violations.append((atyp, host, port))
                client.sendall(b"\x05\x02\x00\x01\x00\x00\x00\x00\x00\x00")
                return
            elif atyp == 0x04:
                host = socket.inet_ntop(socket.AF_INET6, recv_exact(client, 16))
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

            client.settimeout(None)
            upstream.settimeout(None)
            t1 = threading.Thread(target=self._pipe, args=(client, upstream), daemon=True)
            t2 = threading.Thread(target=self._pipe, args=(upstream, client), daemon=True)
            t1.start()
            t2.start()
            t1.join()
            t2.join()
        except (OSError, EOFError):
            pass
        finally:
            try:
                client.close()
            except OSError:
                pass
            if upstream is not None:
                try:
                    upstream.close()
                except OSError:
                    pass

    def close(self):
        self._stop.set()
        try:
            self.sock.close()
        except OSError:
            pass


def run(session, *args, ok=True, input=None):
    env = {**CLIENT_ENV, "LETMEKNOW_HOME": home(session)}
    result = subprocess.run(
        [BIN, "--session", FPS[session], *args],
        env=env, input=input, capture_output=True, text=True, encoding="utf-8", timeout=120,
    )
    if ok and result.returncode:
        sys.exit(f"{session} {args}: {result.stderr}")
    return json.loads(result.stdout) if result.returncode == 0 else result.stderr


class Listener:
    def __init__(self, session, proxy_url):
        self.session, self.lines = session, queue.Queue()
        env = {**CLIENT_ENV, "LETMEKNOW_HOME": home(session)}
        args = [BIN, "--proxy", proxy_url, *(["--session", FPS[session]] if session in FPS else []), "listen"]
        self.stderr = open(os.path.join(TMP, f"{session}.log"), "a")
        self.proc = subprocess.Popen(
            args, env=env, stdout=subprocess.PIPE, stderr=self.stderr, text=True, encoding="utf-8",
        )
        threading.Thread(target=self.read, daemon=True).start()
        self.ready = self.printed("ready")
        FPS[session] = self.ready["fp"]
        self.told = set()

    def read(self):
        for line in self.proc.stdout:
            self.lines.put(json.loads(line))

    def printed(self, kind, predicate=lambda e: True, timeout=30):
        deadline, seen = time.time() + timeout, []
        while time.time() < deadline:
            try:
                event = self.lines.get(timeout=max(0.05, deadline - time.time()))
            except queue.Empty:
                break
            if event["type"] == kind and predicate(event):
                return event
            seen.append(event)
        sys.exit(f"{self.session}: no {kind} printed, only {seen}")

    def expect(self, kind, predicate=lambda e: True, timeout=60):
        deadline = time.time() + timeout
        while time.time() < deadline:
            with open(self.ready["log"], encoding="utf-8") if os.path.exists(self.ready["log"]) else io.StringIO() as log:
                for line in log:
                    event = json.loads(line)
                    if event["type"] == "warning":
                        sys.exit(f"{self.session} warning: {event}")
                    if event["type"] == kind and predicate(event) and line not in self.told:
                        self.told.add(line)
                        return event
            time.sleep(0.2)
        sys.exit(f"{self.session}: no {kind} event in its log")


def serve():
    cert, key = os.path.join(TMP, "cert.pem"), os.path.join(TMP, "key.pem")
    subprocess.run(
        ["cargo", "run", "-q", "-p", "letmeknow", "--example", "self_signed", "--", cert, key],
        cwd=ROOT, check=True,
    )
    https = free_port()
    args = [
        BIN, "serve",
        "--domain", "localhost",
        "--https-port", str(https),
        "--http-port", str(free_port()),
        "--state", os.path.join(TMP, "serve"),
        "--membership=true",
        "--carrier=true",
        "--cert", cert,
        "--key", key,
    ]
    subprocess.run(args + ["--initialize"], env=BASE_ENV, check=True, stdout=subprocess.DEVNULL)
    proc = subprocess.Popen(
        args, env=BASE_ENV, stdout=subprocess.PIPE, stderr=open(os.path.join(TMP, "serve.log"), "w"), text=True,
    )
    domain = proc.stdout.readline().strip().removeprefix("membership: ")
    proc.stdout.readline()
    deadline = time.time() + 30
    while True:
        try:
            with socket.create_connection(("127.0.0.1", https), timeout=1):
                break
        except OSError:
            if proc.poll() is not None or time.time() >= deadline:
                proc.kill()
                proc.wait()
                sys.exit(f"serve did not listen on {https}")
            time.sleep(0.05)
    return proc, cert, domain, https


def test_fail_closed_proxy_rejections(socks_port):
    bad_cases = [
        ("socks5:// DNS-leaking CLI flag", ["--proxy", f"socks5://127.0.0.1:{socks_port}", "listen"], {}, "socks5h://"),
        ("socks4:// DNS-leaking CLI flag", ["--proxy", f"socks4://127.0.0.1:{socks_port}", "listen"], {}, "socks5h://"),
        ("socks4a:// non-isolating CLI flag", ["--proxy", f"socks4a://127.0.0.1:{socks_port}", "listen"], {}, "socks5h://"),
        ("malformed --proxy URL", ["--proxy", "not-a-url", "listen"], {}, None),
        ("socks5:// DNS-leaking HTTPS_PROXY env", ["listen"], {"HTTPS_PROXY": f"socks5://127.0.0.1:{socks_port}"}, "socks5h://"),
        ("socks4a:// non-isolating HTTPS_PROXY env", ["listen"], {"HTTPS_PROXY": f"socks4a://127.0.0.1:{socks_port}"}, "socks5h://"),
    ]
    for idx, (label, extra_args, extra_env, expected_hint) in enumerate(bad_cases):
        env = {**CLIENT_ENV, **extra_env, "LETMEKNOW_HOME": home(f"bad-{idx}")}
        res = subprocess.run(
            [BIN, *extra_args],
            env=env, capture_output=True, text=True, encoding="utf-8", timeout=15,
        )
        hint_ok = expected_hint is None or expected_hint in res.stderr
        check(
            res.returncode != 0 and hint_ok,
            f"fail-closed rejects {label} (exit={res.returncode}, stderr={res.stderr.strip()!r})",
        )


def main():
    if "LMK_E2E_BIN" not in os.environ:
        subprocess.run(["cargo", "build", "-q", "-p", "letmeknow"], cwd=ROOT, check=True)
    server, cert, domain, https_port = serve()
    socks = Socks5Server()
    listeners = []
    passed = False
    try:
        CLIENT_ENV.update(
            LETMEKNOW_CA=cert,
            LETMEKNOW_MEMBERSHIP=domain,
            LETMEKNOW_ALLOW_LOCAL_CARRIER="1",
        )

        # Fail-closed CLI and env proxy validation checks.
        test_fail_closed_proxy_rejections(socks.port)

        proxy_url = f"socks5h://127.0.0.1:{socks.port}"
        alice, bob = Listener("alice", proxy_url), Listener("bob", proxy_url)
        listeners += [alice, bob]

        invite = run("alice", "invite")
        check(invite["link"].startswith("https://letmeknow.dev/i#17."), "alice creates #17. invite over socks5h://")
        joined = run("bob", "join", invite["link"])
        check(joined["group"] == invite["group"], "bob joins over socks5h://")
        alice.expect("joined", lambda e: e["member"] == bob.ready["fp"])

        sent = run("alice", "send", "hello over tor socks5h")
        got = bob.expect("message", lambda e: e["content"] == "hello over tor socks5h")
        check(got["id"] == sent["id"], "bob receives message over socks5h://")

        attach_path = os.path.join(TMP, "tor-note.txt")
        with open(attach_path, "wb") as f:
            f.write(b"onion-safe-payload")
        run("alice", "send", "--attach", attach_path, "tor attachment")
        got_att = bob.expect("message", lambda e: e["content"] == "tor attachment")
        with open(got_att["attachment"]["path"], "rb") as f:
            check(f.read() == b"onion-safe-payload", "attachment arrives intact over socks5h://")

        reply = run("bob", "send", "--reply-to", got["id"], "reply over socks5h")
        got_reply = alice.expect("message", lambda e: e["content"] == "reply over socks5h")
        check(got_reply["id"] == reply["id"], "alice receives reply over socks5h://")

        with socks._lock:
            auths = set(socks.auths)
            requests = list(socks.requests)
            violations = list(socks.atyp_violations)

        check(len(violations) == 0, f"zero IPv4/IPv6 ATYP DNS-leak requests (violations={violations})")
        check(len(requests) >= 4, f"both planes for both sessions traversed SOCKS5h (requests={len(requests)})")
        check(
            all(atyp == 0x03 and host == "localhost" and port == https_port for atyp, host, port in requests),
            f"every SOCKS5 CONNECT used ATYP=0x03 domain 'localhost:{https_port}' ({requests})",
        )

        p1_users = {u for u, _ in auths if u.startswith("lmk-p1-")}
        p2_users = {u for u, _ in auths if u.startswith("lmk-p2-")}
        check(len(p1_users) >= 2, f"Plane 1 presented distinct random SOCKS5 auth usernames ({sorted(p1_users)})")
        check(len(p2_users) >= 2, f"Plane 2 presented distinct random SOCKS5 auth usernames ({sorted(p2_users)})")
        check(p1_users.isdisjoint(p2_users), "Plane 1 and Plane 2 SOCKS5 usernames are strictly disjoint (IsolateSOCKSAuth)")
        print("all ok")
        passed = True
    finally:
        for listener in listeners:
            listener.proc.kill()
        server.kill()
        socks.close()
        for listener in listeners:
            listener.proc.wait()
        server.wait()
        if passed:
            shutil.rmtree(TMP, ignore_errors=True)


if __name__ == "__main__":
    main()
