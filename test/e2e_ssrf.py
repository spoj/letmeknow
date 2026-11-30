#!/usr/bin/env python3
"""E2E verification of default PublicOnly SSRF egress protection (without LETMEKNOW_ALLOW_LOCAL_CARRIER=1).
LMK_E2E_BIN tests an already-built native artifact."""
import json, os, queue, shutil, socket, subprocess, sys, tempfile, threading, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.environ.get("LMK_E2E_BIN") or os.path.join(
    ROOT,
    os.environ.get("CARGO_TARGET_DIR", "target"),
    "debug",
    "letmeknow" + (".exe" if os.name == "nt" else ""),
)
TMP = tempfile.mkdtemp(prefix="lmk-e2e-ssrf-")

STRIP_ENV = (
    "HTTP_PROXY", "http_proxy",
    "HTTPS_PROXY", "https_proxy",
    "ALL_PROXY", "all_proxy",
    "NO_PROXY", "no_proxy",
    "LETMEKNOW_PROXY",
    "LETMEKNOW_SESSION",
    "LETMEKNOW_ALLOW_LOCAL_CARRIER",
)
BASE_ENV = {k: v for k, v in os.environ.items() if k not in STRIP_ENV}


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


class Listener:
    def __init__(self, session, env):
        self.session, self.env, self.lines = session, {**env, "LETMEKNOW_HOME": home(session)}, queue.Queue()
        self.stderr = open(os.path.join(TMP, f"{session}.log"), "a")
        self.proc = subprocess.Popen(
            [BIN, "listen"], env=self.env, stdout=subprocess.PIPE, stderr=self.stderr, text=True, encoding="utf-8",
        )
        threading.Thread(target=self.read, daemon=True).start()
        self.ready = self.printed("ready")
        self.fp = self.ready["fp"]

    def read(self):
        for line in self.proc.stdout:
            self.lines.put(json.loads(line))

    def printed(self, kind, timeout=30):
        deadline, seen = time.time() + timeout, []
        while time.time() < deadline:
            try:
                event = self.lines.get(timeout=max(0.05, deadline - time.time()))
            except queue.Empty:
                break
            if event["type"] == kind:
                return event
            seen.append(event)
        sys.exit(f"{self.session}: no {kind} printed, only {seen}")

    def run(self, *args, ok=True, timeout=30):
        result = subprocess.run(
            [BIN, "--session", self.fp, *args],
            env=self.env, capture_output=True, text=True, encoding="utf-8", timeout=timeout,
        )
        if ok and result.returncode:
            sys.exit(f"{self.session} {args}: {result.stderr}")
        return json.loads(result.stdout) if result.returncode == 0 else result.stderr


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
    return proc, cert, domain


def main():
    if "LMK_E2E_BIN" not in os.environ:
        subprocess.run(["cargo", "build", "-q", "-p", "letmeknow"], cwd=ROOT, check=True)
    server, cert, domain = serve()
    listeners = []
    passed = False
    try:
        # 1. Default PublicOnly (NO LETMEKNOW_ALLOW_LOCAL_CARRIER) MUST fail closed on `localhost:<port>`.
        public_env = {
            **BASE_ENV,
            "LETMEKNOW_CA": cert,
            "LETMEKNOW_MEMBERSHIP": domain,
            "LETMEKNOW_HOME": home("bob_public_only"),
        }
        assert "LETMEKNOW_ALLOW_LOCAL_CARRIER" not in public_env
        res_localhost = subprocess.run(
            [BIN, "listen"], env=public_env, capture_output=True, text=True, encoding="utf-8", timeout=15,
        )
        check(
            res_localhost.returncode != 0 and "PublicOnly" in res_localhost.stderr,
            f"default PublicOnly rejects localhost membership on listen ({res_localhost.stderr.strip()})",
        )

        # 2. Default PublicOnly MUST make zero TCP connections to a loopback 127.0.0.1 canary listener.
        canary_hits = []
        canary_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        canary_sock.bind(("127.0.0.1", 0))
        canary_sock.listen(5)
        canary_port = canary_sock.getsockname()[1]
        canary_sock.settimeout(0.3)

        def watch_canary():
            deadline = time.time() + 2.5
            while time.time() < deadline:
                try:
                    conn, addr = canary_sock.accept()
                    canary_hits.append(addr)
                    conn.close()
                except socket.timeout:
                    pass
                except OSError:
                    break

        t = threading.Thread(target=watch_canary, daemon=True)
        t.start()

        canary_env = {
            **BASE_ENV,
            "LETMEKNOW_CA": cert,
            "LETMEKNOW_MEMBERSHIP": f"127.0.0.1:{canary_port}",
            "LETMEKNOW_HOME": home("canary_public_only"),
        }
        res_canary = subprocess.run(
            [BIN, "listen"], env=canary_env, capture_output=True, text=True, encoding="utf-8", timeout=15,
        )
        check(
            res_canary.returncode != 0,
            f"default PublicOnly rejects 127.0.0.1 membership ({res_canary.stderr.strip()})",
        )
        t.join(timeout=4.0)
        canary_sock.close()
        check(len(canary_hits) == 0, f"PublicOnly made zero TCP connections to loopback canary (hits={canary_hits})")

        # 3. Cloud metadata IP (`169.254.169.254`), blocked `.internal` suffix, and raw IP literal `127.0.0.1`
        #    carrier URLs are rejected on `invite --carrier` even when `LETMEKNOW_ALLOW_LOCAL_CARRIER=1`.
        local_env = {
            **BASE_ENV,
            "LETMEKNOW_CA": cert,
            "LETMEKNOW_MEMBERSHIP": domain,
            "LETMEKNOW_ALLOW_LOCAL_CARRIER": "1",
        }
        alice = Listener("alice_local", local_env)
        listeners.append(alice)

        err_meta = alice.run("invite", "--carrier", "https://169.254.169.254", ok=False)
        check(
            bool(err_meta) and "unrecognized" not in err_meta.lower(),
            f"cloud metadata IP carrier URL rejected ({err_meta.strip()})",
        )

        err_internal = alice.run("invite", "--carrier", "https://metadata.google.internal", ok=False)
        check(
            bool(err_internal) and "unrecognized" not in err_internal.lower(),
            f".internal carrier URL rejected ({err_internal.strip()})",
        )

        err_ip_loopback = alice.run("invite", "--carrier", f"https://127.0.0.1:{canary_port}", ok=False)
        check(
            bool(err_ip_loopback) and "unrecognized" not in err_ip_loopback.lower(),
            f"raw 127.0.0.1 IP literal carrier URL rejected ({err_ip_loopback.strip()})",
        )

        print("all ok")
        passed = True
    finally:
        for listener in listeners:
            listener.proc.kill()
        server.kill()
        for listener in listeners:
            listener.proc.wait()
        server.wait()
        if passed:
            shutil.rmtree(TMP, ignore_errors=True)


if __name__ == "__main__":
    main()
