#!/usr/bin/env python3
"""Native letmeknow devices use the local dual-plane HTTPS membership authority and store-and-forward carrier.
LMK_E2E_BIN tests an already-built native artifact."""
import hashlib, os, threading, time
import common
from common import check, sha256_file, until


def content(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def main():
    with common.Harness("lmk-e2e-") as h:
        server = h.serve()
        alice, bob, carol = (h.listen(s) for s in ("alice", "bob", "carol"))
        check(os.path.samefile(alice.ready["bin"], h.bin), "ready names the session's program, which runs the other commands")

        # A hybrid invite on protocol 18 (no legacy iroh `via` field), and chat.
        invite = h.run("alice", "invite")
        check(invite["link"].startswith("https://letmeknow.dev/i#18h."), "invite gives a hybrid #18h. link to a new chat")
        check("via" not in invite, "invite output has no legacy iroh `via` field")
        group = invite["group"]
        alice_group = h.run("alice", "groups")["groups"][0]
        check("serve" in alice_group["membership"], "its log is on the local letmeknow serve")
        expected_carrier = f"https://{server.domain}"
        check(alice_group.get("carrier") == expected_carrier, "groups reports active carrier URL")
        carrier_info = h.run("alice", "carrier")
        check(
            carrier_info == {"group": group, "carrier": expected_carrier, "mode": "directory"},
            f"carrier subcommand reports active directory carrier ({carrier_info})",
        )
        joined = h.run("bob", "join", invite["link"])
        check(joined["group"] == group and len(joined["members"]) + joined.get("offline", 0) == 2, "bob joins through the link")
        event = alice.expect("joined")
        check(event["member"] == bob.fp, "alice sees bob join")
        check("unknown, used or expired" in h.run("carol", "join", invite["link"], ok=False), "an invite link works once")
        alice_members = h.run("alice", "members", "--all")["members"]
        check(bob.fp in [m["fp"] for m in alice_members], "alice's members list bob by fingerprint")
        check(all("iroh" not in m for m in alice_members), "members output has no legacy `iroh` field")
        device = h.run("alice", "device")
        check(len(device["fp"]) == 16 and len(device["key"]) == 64 and device == h.run("alice", "device"), "device gives this home's device, made once")
        device = {"fp": device["fp"]}
        members = until(lambda: h.run("bob", "members", "--all")["members"], lambda ms: any(m.get("device") == device for m in ms))
        check(any(m["fp"] == alice.fp and m.get("device") == device and m.get("admin") for m in members), "bob's members show the device alice runs on, and that she is an admin")

        sent = h.run("alice", "send", "hello bob")
        check(sent.get("id") and "pos" not in sent, "send answers the message's id at once")
        got = bob.expect("message")
        check(got["content"] == "hello bob" and got["from"] == alice.fp, "bob receives it from alice")
        reply = h.run("bob", "send", "--reply-to", got["id"], "hi alice")["id"]
        answer = alice.expect("message", lambda e: e["from"] == bob.fp)
        check(answer["reply_to"] == got["id"] and "direct" not in answer, "a reply names what it answers")
        check(alice.printed("message")["id"] == reply, "a reply wakes its addressee: it prints")

        # Passive last_seen never uses "now" (uses "0m", etc.).
        seen_members = until(
            lambda: h.run("alice", "members", "--all")["members"],
            lambda ms: any(m["fp"] == bob.fp and "last_seen" in m for m in ms),
        )
        bob_entry = next(m for m in seen_members if m["fp"] == bob.fp)
        check(bob_entry.get("last_seen") not in (None, "now"), f"passive last_seen reports duration ({bob_entry.get('last_seen')})")

        # send --only succeeds when all other current members are named in --to.
        only_ok = h.run("alice", "send", "--to", bob.fp, "--only", "pinned to bob")
        check("id" in only_ok, "send --only succeeds when --to covers every other current member")
        got_only = bob.expect("message", lambda e: e["content"] == "pinned to bob")
        check(got_only["id"] == only_ok["id"], "bob receives the --only message")

        # A small attachment.
        token = h.write("token.txt", "s3cret")
        h.run("alice", "send", "--attach", token, "the token")
        message = bob.expect("message", lambda e: e["content"] == "the token")
        check(content(message["attachment"]["path"]) == "s3cret", "the attachment arrives as a private file")

        # A ~12 MiB raw attachment (exercises the top 16 MiB + 64 KiB S&F bucket under unified 16 MiB MAX_MESSAGE).
        raw_size = (12 << 20) - (64 << 10)
        big_bytes = os.urandom(raw_size)
        big_hash = hashlib.sha256(big_bytes).hexdigest()
        big_path = h.write("large-12m.bin", big_bytes)
        h.run("alice", "send", "--attach", big_path, "twelve mib payload")
        big_msg = bob.expect("message", lambda e: e["content"] == "twelve mib payload", timeout=90)
        got_size, got_hash = sha256_file(big_msg["attachment"]["path"])
        check(got_size == raw_size and got_hash == big_hash, "12 MiB raw attachment arrives byte-identical over S&F")

        # Carol joins through bob, who is no admin, once alice, who is, admits her device.
        carols = h.run("carol", "device")
        admitted = h.run("alice", "admitted", "add", carols["key"])["admitted"]
        check(admitted == [{"fp": carols["fp"]}], "an admin admits a device by its key")
        until(lambda: h.run("bob", "admins")["admitted"], lambda listed: listed == admitted)
        joined = h.run("carol", "join", h.run("bob", "invite", f"--group={group}")["link"])
        check(len(joined["members"]) + joined.get("offline", 0) == 3, "a member invites another")
        alice.expect("joined", lambda e: e["member"] == carol.fp and e["by"] == bob.fp)
        check("no admin" in h.run("bob", "remove", carol.fp, ok=False), "a member that is no admin removes no one")

        # send --only fails closed when another member (carol) is omitted from --to.
        only_refused = h.run("alice", "send", "--to", bob.fp, "--only", "missing carol", ok=False)
        check(bool(only_refused), "send --only fails when a current member is not listed in --to")

        # A removal, of the members on carol's device (tests forget/scrub on removal).
        carols = {"fp": carols["fp"]}
        until(lambda: h.run("alice", "members", "--all")["members"], lambda ms: any(m.get("device") == carols for m in ms))
        removed = h.run("alice", "remove", f"--group={group}", "--device", carols["fp"][:8])
        check(removed["removed"] == [carol.fp], "remove --device removes the member on that device")
        check(carol.expect("removed")["by"] == alice.fp, "carol is told alice removed her")
        alice.expect("left", lambda e: e["member"] == carol.fp)
        check(h.run("carol", "groups") == {}, "carol is in no group after removal and forget/scrub")

        # Durable async inviter-only hybrid admission + offline catch-up:
        # Only Bob (the sole holder of invite_sk) can admit Erin. Bob stops before Erin starts joining;
        # Erin posts her PendingJoin to the dropbox and waits while Alice sends a message. When Bob
        # restarts, he catches up on Alice's message AND automatically admits Erin's waiting join.
        link = h.run("bob", "invite", f"--group={group}")["link"]
        erin = h.listen("erin")
        h.run("alice", "admitted", "add", h.run("erin", "device")["key"])

        stopping = time.time()
        h.stop(bob)
        check(time.time() - stopping < 5.0, "a session stops promptly")

        erin_join = {}

        def join_in_background():
            try:
                erin_join["result"] = h.run("erin", "join", link)
            except BaseException as exc:
                erin_join["error"] = exc

        join_thread = threading.Thread(target=join_in_background, daemon=True)
        join_thread.start()
        time.sleep(1.5)
        check(join_thread.is_alive(), "inviter-only admission: join waits while inviter bob is stopped (alice does not admit)")

        missed = h.run("alice", "send", f"--group={group}", "while you were away")
        check("id" in missed, "alice sends while bob is away")

        bob = h.listen("bob")
        got = bob.expect("message", lambda e: e["content"] == "while you were away", timeout=60)
        check(got["group"] == group and got["id"] == missed["id"], "a restarted session catches up on what it missed")

        join_thread.join(timeout=60)
        check(not join_thread.is_alive() and "error" not in erin_join, f"restarted inviter bob admits erin's waiting join ({erin_join.get('error')})")
        joined = erin_join["result"]
        check(joined["group"] == group and len(joined["members"]) + joined.get("offline", 0) == 3, "erin finishes joining once bob returns")
        check(alice.expect("joined", lambda e: e["member"] == erin.fp, timeout=30)["by"] == bob.fp, "alice sees erin admitted by bob")

        # Voluntary leave + forget/scrub.
        left = h.run("erin", "leave", f"--group={group}")
        check(left.get("left") is True or left.get("pending") is True, "erin leaves the group")
        alice.expect("left", lambda e: e["member"] == erin.fp, timeout=30)
        until(lambda: h.run("erin", "groups"), lambda gs: gs == {}, timeout=20)
        check(h.run("erin", "groups") == {}, "erin has no groups after leave and scrub")

        h.finish()


if __name__ == "__main__":
    main()
