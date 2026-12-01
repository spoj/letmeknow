#!/usr/bin/env python3
"""Native 0.28 sessions use the local dual-plane HTTPS membership authority and store-and-forward carrier.
LMK_E2E_BIN tests an already-built native artifact."""
import hashlib, io, json, os, queue, shutil, socket, subprocess, sys, tempfile, threading, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.environ.get("LMK_E2E_BIN") or os.path.join(
    ROOT,
    os.environ.get("CARGO_TARGET_DIR", "target"),
    "debug",
    "letmeknow" + (".exe" if os.name == "nt" else ""),
)
TMP = tempfile.mkdtemp(prefix="lmk-e2e-")

# Strip ambient proxy vars so local HTTPS tests do not accidentally route through a host proxy.
STRIP_ENV = (
    "HTTP_PROXY", "http_proxy",
    "HTTPS_PROXY", "https_proxy",
    "ALL_PROXY", "all_proxy",
    "NO_PROXY", "no_proxy",
    "LETMEKNOW_PROXY",
    "LETMEKNOW_SESSION",
)
ENV = {k: v for k, v in os.environ.items() if k not in STRIP_ENV}
ENV["LETMEKNOW_ALLOW_LOCAL_CARRIER"] = "1"


def free_port():
    """A free TCP port on localhost."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp:
        tcp.bind(("127.0.0.1", 0))
        return tcp.getsockname()[1]


def check(condition, message):
    if not condition:
        sys.exit(f"FAIL: {message}")
    print(f"ok - {message}")


def home(name):
    return os.path.join(TMP, name)


# Each session's fingerprint, which names it once its `ready` gave it.
FPS = {}


def run(session, *args, ok=True, input=None, bin=BIN):
    env = {**ENV, "LETMEKNOW_HOME": home(session)}
    result = subprocess.run(
        [bin, "--session", FPS[session], *args],
        env=env, input=input, capture_output=True, text=True, encoding="utf-8", timeout=120,
    )
    if ok and result.returncode:
        sys.exit(f"{session} {args}: {result.stderr}")
    return json.loads(result.stdout) if result.returncode == 0 else result.stderr


class Listener:
    """A session process, in a home of its own."""

    def __init__(self, session, bin=BIN):
        self.session, self.lines = session, queue.Queue()
        env = {**ENV, "LETMEKNOW_HOME": home(session)}
        args = [bin, *(["--session", FPS[session]] if session in FPS else []), "listen"]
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
        """The next printed event of `kind`, skipping others."""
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

    def expect(self, kind, predicate=lambda e: True, timeout=30):
        """The first event of `kind` in the session's log that it did not return before; a warning there fails."""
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

    def stop(self):
        # SIGTERM where there are signals; on Windows, the process ends at once.
        self.proc.terminate()
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            sys.exit(f"{self.session}: listen did not stop")


def write(name, data):
    path = os.path.join(TMP, name)
    with open(path, "wb") as f:
        f.write(data if isinstance(data, bytes) else data.encode())
    return path


def content(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def sha256_file(path):
    h = hashlib.sha256()
    size = 0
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


def serve():
    """A local dual-plane `letmeknow serve` (membership + carrier) with a self-signed certificate."""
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
    subprocess.run(args + ["--initialize"], env=ENV, check=True, stdout=subprocess.DEVNULL)
    proc = subprocess.Popen(
        args, env=ENV, stdout=subprocess.PIPE, stderr=open(os.path.join(TMP, "serve.log"), "w"), text=True,
    )
    domain = proc.stdout.readline().strip().removeprefix("membership: ")
    proc.stdout.readline()  # key: its public key, which the directory names
    # serve prints its domain and key before it binds its HTTPS port.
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
    ENV.update(LETMEKNOW_CA=cert, LETMEKNOW_MEMBERSHIP=domain, LETMEKNOW_ALLOW_LOCAL_CARRIER="1")
    return proc


def main():
    if "LMK_E2E_BIN" not in os.environ:
        subprocess.run(["cargo", "build", "-q", "-p", "letmeknow"], cwd=ROOT, check=True)
    server = serve()
    listeners = []
    passed = False
    try:
        alice, bob, carol = (Listener(s) for s in ("alice", "bob", "carol"))
        listeners += [alice, bob, carol]
        check(os.path.samefile(alice.ready["bin"], BIN), "ready names the session's program, which runs the other commands")

        # An invite (#17., no legacy iroh `via` field), and chat.
        invite = run("alice", "invite")
        check(invite["link"].startswith("https://letmeknow.dev/i#17."), "invite gives a #17. link to a new chat")
        check("via" not in invite, "invite output has no legacy iroh `via` field")
        group = invite["group"]
        alice_group = run("alice", "groups")["groups"][0]
        check("serve" in alice_group["membership"], "its log is on the local letmeknow serve")
        expected_carrier = f"https://{ENV['LETMEKNOW_MEMBERSHIP']}"
        check(alice_group.get("carrier") == expected_carrier, "groups reports active carrier URL")
        carrier_info = run("alice", "carrier")
        check(
            carrier_info == {"group": group, "carrier": expected_carrier, "mode": "directory"},
            f"carrier subcommand reports active directory carrier ({carrier_info})",
        )
        joined = run("bob", "join", invite["link"])
        check(joined["group"] == group and len(joined["members"]) + joined.get("offline", 0) == 2, "bob joins through the link")
        event = alice.expect("joined")
        check(event["member"] == bob.ready["fp"], "alice sees bob join")
        check("unknown, used or expired" in run("carol", "join", invite["link"], ok=False), "an invite link works once")
        alice_members = run("alice", "members", "--all")["members"]
        check(bob.ready["fp"] in [m["fp"] for m in alice_members], "alice's members list bob by fingerprint")
        check(all("iroh" not in m for m in alice_members), "members output has no legacy `iroh` field")
        device = run("alice", "device")
        check(len(device["fp"]) == 16 and len(device["key"]) == 64 and device == run("alice", "device"), "device gives this home's device, made once")
        device = {"fp": device["fp"]}
        members = until(lambda: run("bob", "members", "--all")["members"], lambda ms: any(m.get("device") == device for m in ms))
        check(any(m["fp"] == alice.ready["fp"] and m.get("device") == device and m.get("admin") for m in members), "bob's members show the device alice runs on, and that she is an admin")

        sent = run("alice", "send", "hello bob")
        check(sent.get("id") and "pos" not in sent, "send answers the message's id at once")
        got = bob.expect("message")
        check(got["content"] == "hello bob" and got["from"] == alice.ready["fp"], "bob receives it from alice")
        reply = run("bob", "send", "--reply-to", got["id"], "hi alice")["id"]
        answer = alice.expect("message")
        check(answer["reply_to"] == got["id"] and "direct" not in answer, "a reply names what it answers")
        check(alice.printed("message")["id"] == reply, "a reply wakes its addressee: it prints")

        # Passive last_seen never uses "now" (uses "0m", etc.).
        seen_members = until(
            lambda: run("alice", "members", "--all")["members"],
            lambda ms: any(m["fp"] == bob.ready["fp"] and "last_seen" in m for m in ms),
        )
        bob_entry = next(m for m in seen_members if m["fp"] == bob.ready["fp"])
        check(bob_entry.get("last_seen") not in (None, "now"), f"passive last_seen reports duration ({bob_entry.get('last_seen')})")

        # send --only succeeds when all other current members are named in --to.
        only_ok = run("alice", "send", "--to", bob.ready["fp"], "--only", "pinned to bob")
        check("id" in only_ok, "send --only succeeds when --to covers every other current member")
        got_only = bob.expect("message", lambda e: e["content"] == "pinned to bob")
        check(got_only["id"] == only_ok["id"], "bob receives the --only message")

        # A small attachment.
        token = write("token.txt", "s3cret")
        run("alice", "send", "--attach", token, "the token")
        message = bob.expect("message", lambda e: e["content"] == "the token")
        check(content(message["attachment"]["path"]) == "s3cret", "the attachment arrives as a private file")

        # A ~12 MiB raw attachment (exercises the top 16 MiB + 64 KiB S&F bucket under unified 16 MiB MAX_MESSAGE).
        raw_size = (12 << 20) - (64 << 10)
        big_bytes = os.urandom(raw_size)
        big_hash = hashlib.sha256(big_bytes).hexdigest()
        big_path = write("large-12m.bin", big_bytes)
        run("alice", "send", "--attach", big_path, "twelve mib payload")
        big_msg = bob.expect("message", lambda e: e["content"] == "twelve mib payload", timeout=90)
        got_size, got_hash = sha256_file(big_msg["attachment"]["path"])
        check(got_size == raw_size and got_hash == big_hash, "12 MiB raw attachment arrives byte-identical over S&F")

        # Carol joins through bob, who is no admin, once alice, who is, admits her device.
        carols = run("carol", "device")
        admitted = run("alice", "admitted", "add", carols["key"])["admitted"]
        check(admitted == [{"fp": carols["fp"]}], "an admin admits a device by its key")
        until(lambda: run("bob", "admins")["admitted"], lambda listed: listed == admitted)
        joined = run("carol", "join", run("bob", "invite", f"--group={group}")["link"])
        check(len(joined["members"]) + joined.get("offline", 0) == 3, "a member invites another")
        alice.expect("joined", lambda e: e["member"] == carol.ready["fp"] and e["by"] == bob.ready["fp"])
        check("no admin" in run("bob", "remove", carol.ready["fp"], ok=False), "a member that is no admin removes no one")

        # send --only fails closed when another member (carol) is omitted from --to.
        only_refused = run("alice", "send", "--to", bob.ready["fp"], "--only", "missing carol", ok=False)
        check(bool(only_refused), "send --only fails when a current member is not listed in --to")

        # A removal, of the members on carol's device (tests forget/scrub on removal).
        carols = {"fp": carols["fp"]}
        until(lambda: run("alice", "members", "--all")["members"], lambda ms: any(m.get("device") == carols for m in ms))
        removed = run("alice", "remove", f"--group={group}", "--device", carols["fp"][:8])
        check(removed["removed"] == [carol.ready["fp"]], "remove --device removes the member on that device")
        check(carol.expect("removed")["by"] == alice.ready["fp"], "carol is told alice removed her")
        alice.expect("left", lambda e: e["member"] == carol.ready["fp"])
        check(run("carol", "groups") == {}, "carol is in no group after removal and forget/scrub")

        # Durable async inviter-only (#17.) admission + offline catch-up:
        # Only Bob (the sole holder of invite_sk) can admit Erin. Bob stops before Erin starts joining;
        # Erin posts her PendingJoin to the dropbox and waits while Alice sends a message. When Bob
        # restarts, he catches up on Alice's message AND automatically admits Erin's waiting join.
        link = run("bob", "invite", f"--group={group}")["link"]
        erin = Listener("erin")
        listeners.append(erin)
        run("alice", "admitted", "add", run("erin", "device")["key"])

        stopping = time.time()
        bob.stop()
        check(time.time() - stopping < 5.0, "a session stops promptly")
        listeners.remove(bob)

        erin_join = {}

        def join_in_background():
            try:
                erin_join["result"] = run("erin", "join", link)
            except BaseException as exc:
                erin_join["error"] = exc

        join_thread = threading.Thread(target=join_in_background, daemon=True)
        join_thread.start()
        time.sleep(1.5)
        check(join_thread.is_alive(), "inviter-only admission: join waits while inviter bob is stopped (alice does not admit)")

        missed = run("alice", "send", f"--group={group}", "while you were away")
        check("id" in missed, "alice sends while bob is away")

        bob = Listener("bob")
        listeners.append(bob)
        got = bob.expect("message", lambda e: e["content"] == "while you were away", timeout=60)
        check(got["group"] == group and got["id"] == missed["id"], "a restarted session catches up on what it missed")

        join_thread.join(timeout=60)
        check(not join_thread.is_alive() and "error" not in erin_join, f"restarted inviter bob admits erin's waiting join ({erin_join.get('error')})")
        joined = erin_join["result"]
        check(joined["group"] == group and len(joined["members"]) + joined.get("offline", 0) == 3, "erin finishes joining once bob returns")
        check(alice.expect("joined", lambda e: e["member"] == erin.ready["fp"], timeout=30)["by"] == bob.ready["fp"], "alice sees erin admitted by bob")

        # Voluntary leave + forget/scrub.
        left = run("erin", "leave", f"--group={group}")
        check(left.get("left") is True or left.get("pending") is True, "erin leaves the group")
        alice.expect("left", lambda e: e["member"] == erin.ready["fp"], timeout=30)
        until(lambda: run("erin", "groups"), lambda gs: gs == {}, timeout=20)
        check(run("erin", "groups") == {}, "erin has no groups after leave and scrub")

        print("all ok")
        passed = True
    finally:
        for listener in listeners:
            listener.proc.kill()
        server.kill()
        for listener in listeners:
            listener.proc.wait()
        server.wait()
        # A failed run keeps its sessions' logs.
        if passed:
            shutil.rmtree(TMP, ignore_errors=True)


if __name__ == "__main__":
    main()
