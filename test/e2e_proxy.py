#!/usr/bin/env python3
"""E2E test: letmeknow 0.28 works end-to-end through a strict corporate HTTP CONNECT proxy
that explicitly rejects WebSocket upgrades (403), proving both Plane 1 and Plane 2 run over
standard HTTPS tunnels with zero WebSockets."""
import hashlib, io, json, os, queue, shutil, socket, subprocess, sys, tempfile, threading, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.environ.get("LMK_E2E_BIN") or os.path.join(
    ROOT,
    os.environ.get("CARGO_TARGET_DIR", "target"),
    "debug",
    "letmeknow" + (".exe" if os.name == "nt" else ""),
)
TMP = tempfile.mkdtemp(prefix="lmk-e2e-proxy-")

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


class HttpConnectProxy:
    """Minimal RFC 9110 HTTP CONNECT proxy that rejects Upgrade: websocket with 403."""

    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.sock.listen(128)
        self.sock.settimeout(0.5)
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self.connect_count = 0
        self.connect_targets = []
        self.ws_rejected = 0
        self.bytes_forwarded = 0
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
                with self._lock:
                    self.bytes_forwarded += len(data)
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
                with self._lock:
                    self.bytes_forwarded += len(rest)

            client.settimeout(None)
            upstream.settimeout(None)
            t1 = threading.Thread(target=self._pipe, args=(client, upstream), daemon=True)
            t2 = threading.Thread(target=self._pipe, args=(upstream, client), daemon=True)
            t1.start()
            t2.start()
            t1.join()
            t2.join()
        except OSError:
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
    def __init__(self, session):
        self.session, self.lines = session, queue.Queue()
        env = {**CLIENT_ENV, "LETMEKNOW_HOME": home(session)}
        args = [BIN, *(["--session", FPS[session]] if session in FPS else []), "listen"]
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


def sha256_file(path):
    h = hashlib.sha256()
    size = 0
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
            size += len(chunk)
    return size, h.hexdigest()


def main():
    if "LMK_E2E_BIN" not in os.environ:
        subprocess.run(["cargo", "build", "-q", "-p", "letmeknow"], cwd=ROOT, check=True)
    server, cert, domain, https_port = serve()
    proxy = HttpConnectProxy()
    listeners = []
    passed = False
    try:
        verify_proxy_rejects_websocket(proxy.port)
        CLIENT_ENV.update(
            LETMEKNOW_CA=cert,
            LETMEKNOW_MEMBERSHIP=domain,
            LETMEKNOW_ALLOW_LOCAL_CARRIER="1",
            HTTPS_PROXY=f"http://127.0.0.1:{proxy.port}",
        )

        alice, bob = Listener("alice"), Listener("bob")
        listeners += [alice, bob]

        invite = run("alice", "invite")
        check(invite["link"].startswith("https://letmeknow.dev/i#17."), "alice creates #17. invite via HTTP CONNECT proxy")
        joined = run("bob", "join", invite["link"])
        check(joined["group"] == invite["group"], "bob joins through HTTP CONNECT proxy")
        alice.expect("joined", lambda e: e["member"] == bob.ready["fp"])

        sent = run("alice", "send", "hello through corporate proxy")
        got = bob.expect("message", lambda e: e["content"] == "hello through corporate proxy")
        check(got["id"] == sent["id"], "bob receives text message over proxied /sf/1/watch + /pull")

        # ~12 MiB raw attachment through the CONNECT proxy (top 16 MiB + 64 KiB S&F bucket).
        raw_size = (12 << 20) - (64 << 10)
        payload = os.urandom(raw_size)
        expected_hash = hashlib.sha256(payload).hexdigest()
        attach_path = os.path.join(TMP, "proxy-12m.bin")
        with open(attach_path, "wb") as f:
            f.write(payload)
        run("alice", "send", "--attach", attach_path, "proxied 12 MiB attachment")
        got_big = bob.expect("message", lambda e: e["content"] == "proxied 12 MiB attachment", timeout=90)
        got_size, got_hash = sha256_file(got_big["attachment"]["path"])
        check(got_size == raw_size and got_hash == expected_hash, "12 MiB attachment arrives intact over HTTP CONNECT proxy")

        reply = run("bob", "send", "--reply-to", got["id"], "reply through proxy")
        got_reply = alice.expect("message", lambda e: e["content"] == "reply through proxy")
        check(got_reply["id"] == reply["id"], "alice receives reply over HTTP CONNECT proxy")

        with proxy._lock:
            connects = proxy.connect_count
            targets = list(proxy.connect_targets)
            ws_rejected = proxy.ws_rejected
            forwarded = proxy.bytes_forwarded

        check(connects >= 4, f"both planes for both sessions traversed HTTP CONNECT proxy (tunnels={connects})")
        check(all(h == "localhost" and p == https_port for h, p in targets), f"all CONNECT tunnels targeted localhost:{https_port}")
        check(ws_rejected == 1, f"zero WebSocket upgrade attempts from letmeknow (only synthetic probe rejected: {ws_rejected})")
        check(forwarded > raw_size, f"attachment traffic flowed through HTTP CONNECT proxy ({forwarded} bytes)")
        print("all ok")
        passed = True
    finally:
        for listener in listeners:
            listener.proc.kill()
        server.kill()
        proxy.close()
        for listener in listeners:
            listener.proc.wait()
        server.wait()
        if passed:
            shutil.rmtree(TMP, ignore_errors=True)


if __name__ == "__main__":
    main()
