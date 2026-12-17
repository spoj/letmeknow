"""Shared harness for letmeknow Python E2E test suites."""
import hashlib, json, os, queue, shutil, socket, subprocess, sys, tempfile, threading, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXE = ".exe" if os.name == "nt" else ""
STRIP_ENV = (
    "HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy",
    "ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy",
    "LETMEKNOW_PROXY", "LETMEKNOW_SESSION", "LETMEKNOW_ALLOW_LOCAL_CARRIER",
)
BASE_ENV = {k: v for k, v in os.environ.items() if k not in STRIP_ENV}


def resolve_bin():
    if env_bin := os.environ.get("LMK_E2E_BIN"):
        return os.path.abspath(env_bin)
    target = os.environ.get("CARGO_TARGET_DIR", "target")
    return os.path.abspath(os.path.join(ROOT, target, "debug", f"letmeknow{EXE}"))


def ensure_binaries():
    """Return the letmeknow binary path, building bin + examples when LMK_E2E_BIN is unset."""
    bin_path = resolve_bin()
    if os.environ.get("LMK_E2E_BIN"):
        if not os.path.isfile(bin_path):
            sys.exit(f"LMK_E2E_BIN does not exist: {bin_path}")
    else:
        subprocess.run(
            ["cargo", "build", "-q", "--locked", "--bins", "--examples", "-p", "letmeknow"],
            cwd=ROOT, check=True,
        )
    return bin_path


def generate_self_signed(cert, key, bin_path):
    """Generate a localhost/127.0.0.1 cert+key PEM pair using a prebuilt self_signed binary when available."""
    if env_ss := os.environ.get("LMK_SELF_SIGNED_BIN"):
        ss_bin = os.path.abspath(env_ss)
        if not os.path.isfile(ss_bin):
            sys.exit(f"LMK_SELF_SIGNED_BIN does not exist: {ss_bin}")
        subprocess.run([ss_bin, cert, key], check=True)
        return
    adjacent = os.path.join(os.path.dirname(os.path.abspath(bin_path)), "examples", f"self_signed{EXE}")
    if os.path.isfile(adjacent):
        subprocess.run([adjacent, cert, key], check=True)
        return
    subprocess.run(
        ["cargo", "run", "-q", "--locked", "-p", "letmeknow", "--example", "self_signed", "--", cert, key],
        cwd=ROOT, check=True,
    )


def free_port():
    """A free TCP port on localhost."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp:
        tcp.bind(("127.0.0.1", 0))
        return tcp.getsockname()[1]


def check(condition, message):
    if not condition:
        sys.exit(f"FAIL: {message}")
    print(f"ok - {message}")


def sha256_file(path):
    h, size = hashlib.sha256(), 0
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
            size += len(chunk)
    return size, h.hexdigest()


def until(produce, accept, timeout=20):
    deadline = time.time() + timeout
    while True:
        result = produce()
        if accept(result) or time.time() > deadline:
            return result
        time.sleep(0.3)


def close_quietly(sock):
    if sock is not None:
        try:
            sock.close()
        except OSError:
            pass


def relay_sockets(client, upstream, on_bytes=None):
    def pipe(src, dst):
        try:
            while data := src.recv(65536):
                dst.sendall(data)
                if on_bytes is not None:
                    on_bytes(len(data))
        except OSError:
            pass
        finally:
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    client.settimeout(None)
    upstream.settimeout(None)
    threads = [
        threading.Thread(target=pipe, args=(client, upstream), daemon=True),
        threading.Thread(target=pipe, args=(upstream, client), daemon=True),
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join()


class TcpServer:
    """Loopback threaded TCP server base for proxy test doubles."""

    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.sock.listen(128)
        self.sock.settimeout(0.5)
        self._stop, self._lock = threading.Event(), threading.Lock()
        threading.Thread(target=self._accept_loop, daemon=True).start()

    def _accept_loop(self):
        while not self._stop.is_set():
            try:
                client, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_client, args=(client,), daemon=True).start()

    def close(self):
        self._stop.set()
        close_quietly(self.sock)


def _run_cli(bin_path, session, fp, env, *args, ok=True, input=None, timeout=120):
    result = subprocess.run(
        [bin_path, "--session", fp, *args],
        env=env, input=input, capture_output=True, text=True, encoding="utf-8", timeout=timeout,
    )
    if ok and result.returncode:
        sys.exit(f"{session} {args}: {result.stderr}")
    return json.loads(result.stdout) if result.returncode == 0 else result.stderr


class Server:
    """A running local dual-plane `letmeknow serve` (membership + carrier)."""

    def __init__(self, proc, cert, domain, https_port, stderr):
        self.proc, self.cert, self.domain, self.https_port, self.stderr = proc, cert, domain, https_port, stderr

    def kill(self):
        if self.proc.poll() is None:
            self.proc.kill()

    def wait(self):
        self.proc.wait()
        self.stderr.close()


def serve(tmp, bin_path, env=None, *, cert_bin_path=None):
    """Start a local dual-plane `letmeknow serve` with a self-signed certificate."""
    env = BASE_ENV if env is None else env
    cert, key = os.path.join(tmp, "cert.pem"), os.path.join(tmp, "key.pem")
    generate_self_signed(cert, key, cert_bin_path or bin_path)
    https = free_port()
    args = [
        bin_path, "serve", "--domain", "localhost", "--https-port", str(https),
        "--http-port", str(free_port()), "--state", os.path.join(tmp, "serve"),
        "--membership=true", "--carrier=true", "--cert", cert, "--key", key,
    ]
    subprocess.run(args + ["--initialize"], env=env, check=True, stdout=subprocess.DEVNULL)
    stderr = open(os.path.join(tmp, "serve.log"), "w", encoding="utf-8")
    proc = subprocess.Popen(args, env=env, stdout=subprocess.PIPE, stderr=stderr, text=True)
    domain = proc.stdout.readline().strip().removeprefix("membership: ")
    proc.stdout.readline()  # key: its public key, which the directory names
    deadline = time.time() + 30
    while True:
        try:
            with socket.create_connection(("127.0.0.1", https), timeout=1):
                break
        except OSError:
            if proc.poll() is not None or time.time() >= deadline:
                proc.kill()
                proc.wait()
                stderr.close()
                sys.exit(f"serve did not listen on {https}")
            time.sleep(0.05)
    return Server(proc, cert, domain, https, stderr)


class Listener:
    """A session process, in a home of its own."""

    def __init__(self, session, tmp, env, bin_path, fps=None, extra_args=(), expect_timeout=30, listen_args=("--device",)):
        self.session, self.bin, self.default_expect_timeout = session, bin_path, expect_timeout
        self.env = {**env, "LETMEKNOW_HOME": os.path.join(tmp, session)}
        self.lines, self.told = queue.Queue(), set()
        self.stderr = open(os.path.join(tmp, f"{session}.log"), "a", encoding="utf-8")
        args = [bin_path, *extra_args, *(["--session", fps[session]] if fps and session in fps else []), "listen", *listen_args]
        self.proc = subprocess.Popen(
            args, env=self.env, stdout=subprocess.PIPE, stderr=self.stderr, text=True, encoding="utf-8",
        )
        threading.Thread(target=self._read, daemon=True).start()

    def wait_ready(self, fps=None):
        self.ready = self.printed("ready")
        self.fp = self.ready["fp"]
        if fps is not None:
            fps[self.session] = self.fp
        return self

    def _read(self):
        try:
            for line in self.proc.stdout:
                self.lines.put(json.loads(line))
        finally:
            self.lines.put(None)

    def printed(self, kind, predicate=lambda e: True, timeout=30):
        """The next printed event of `kind`, skipping others."""
        deadline, seen = time.time() + timeout, []
        while time.time() < deadline:
            try:
                event = self.lines.get(timeout=max(0.05, deadline - time.time()))
            except queue.Empty:
                break
            if event is None:
                break
            if event["type"] == kind and predicate(event):
                return event
            seen.append(event)
        sys.exit(f"{self.session}: no {kind} printed, only {seen}")

    def expect(self, kind, predicate=lambda e: True, timeout=None):
        """The first event of `kind` in the session's log not returned before; any warning fails."""
        deadline = time.time() + (self.default_expect_timeout if timeout is None else timeout)
        while time.time() < deadline:
            if os.path.exists(self.ready["log"]):
                with open(self.ready["log"], encoding="utf-8") as log:
                    for line in log:
                        event = json.loads(line)
                        if event["type"] == "warning":
                            sys.exit(f"{self.session} warning: {event}")
                        if event["type"] == kind and predicate(event) and line not in self.told:
                            self.told.add(line)
                            return event
            time.sleep(0.2)
        sys.exit(f"{self.session}: no {kind} event in its log")

    def run(self, *args, ok=True, input=None, timeout=120):
        return _run_cli(self.bin, self.session, self.fp, self.env, *args, ok=ok, input=input, timeout=timeout)

    def stop(self):
        # SIGTERM where there are signals; on Windows, the process ends at once.
        self.proc.terminate()
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.kill()
            self.wait()
            sys.exit(f"{self.session}: listen did not stop")
        self.stderr.close()

    def kill(self):
        if self.proc.poll() is None:
            self.proc.kill()

    def wait(self):
        self.proc.wait()
        self.stderr.close()


class Harness:
    """Lifecycle manager for an E2E test run (temp dir, binaries, server, listeners, cleanup)."""

    def __init__(self, prefix, expect_timeout=30):
        self.tmp, self.bin = tempfile.mkdtemp(prefix=prefix), ensure_binaries()
        self.base_env = dict(BASE_ENV)
        self.env = {**BASE_ENV, "LETMEKNOW_ALLOW_LOCAL_CARRIER": "1"}
        self.fps, self.listeners, self._closables = {}, [], []
        self.server, self.expect_timeout, self.passed = None, expect_timeout, False

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        for proc in (*self.listeners, *([self.server] if self.server else [])):
            proc.kill()
        for closable in self._closables:
            closable.close()
        for proc in (*self.listeners, *([self.server] if self.server else [])):
            proc.wait()
        # A failed run keeps its sessions' logs.
        if self.passed:
            shutil.rmtree(self.tmp, ignore_errors=True)
        return False

    def home(self, name):
        return os.path.join(self.tmp, name)

    def write(self, name, data):
        path = os.path.join(self.tmp, name)
        with open(path, "wb") as f:
            f.write(data if isinstance(data, bytes) else data.encode())
        return path

    def track(self, closable):
        self._closables.append(closable)
        return closable

    def serve(self, configure_env=True, *, bin_path=None):
        self.server = serve(self.tmp, bin_path or self.bin, self.base_env, cert_bin_path=self.bin)
        if configure_env:
            self.env.update(LETMEKNOW_CA=self.server.cert, LETMEKNOW_MEMBERSHIP=self.server.domain)
        return self.server

    def listen(self, session, *, env=None, extra_args=(), listen_args=("--device",), bin_path=None):
        listener = Listener(
            session, self.tmp, self.env if env is None else env, bin_path or self.bin,
            fps=self.fps, extra_args=extra_args, expect_timeout=self.expect_timeout,
            listen_args=listen_args,
        )
        self.listeners.append(listener)
        return listener.wait_ready(self.fps)

    def terminal(self, session, resume=None, keep=False):
        listener = Listener(session, self.tmp, self.env, self.bin,
                            extra_args=["--session", resume] if resume else [],
                            listen_args=["--keep"] if keep else [])
        self.listeners.append(listener)
        return listener.wait_ready()

    def run(self, session, *args, ok=True, input=None, timeout=120):
        env = {**self.env, "LETMEKNOW_HOME": self.home(session)}
        return _run_cli(self.bin, session, self.fps[session], env, *args, ok=ok, input=input, timeout=timeout)

    def stop(self, listener):
        listener.stop()
        self.listeners.remove(listener)

    def finish(self):
        print("all ok")
        self.passed = True
