#!/usr/bin/env python3
"""Exercise in-place 0.29.3 -> 0.30 upgrades using temporary homes and a 0.29.3 relay.

LMK_LEGACY_BIN=/path/to/0.29.3/letmeknow LMK_E2E_BIN=/path/to/new/letmeknow \
    LMK_SELF_SIGNED_BIN=/path/to/self_signed python3 -u test/e2e_invite_upgrade.py
The cert helper defaults to examples/self_signed next to LMK_E2E_BIN. No builds are run.
"""
import base64
from contextlib import closing
import hashlib
import os
from pathlib import Path
import sqlite3
import subprocess
import sys

from common import EXE, Harness, check, resolve_bin, until

LINK = "https://letmeknow.dev/i#"


def cli(listener, *args, binary=None):
    return [binary or listener.bin, "--session", listener.fp, *args]


def groups(listener):
    return {r["group"] for r in listener.run("groups", timeout=5).get("groups", [])}


def restart(h, listener, *, binary=None):
    h.stop(listener)
    resumed = h.listen(listener.session, bin_path=binary)
    check(resumed.fp == listener.fp, f"{listener.session} restarts with the same device key")
    return resumed


def carrier_items(h, after=0, *, prefix_bytes=1):
    # Read the outer version byte (and, for key publication, the public X-Wing key).
    db = Path(h.home("serve"), "carrier.db").as_uri() + "?mode=ro"
    with closing(sqlite3.connect(db, uri=True)) as conn:
        return conn.execute("SELECT id, tag, substr(wire, 1, ?) FROM items WHERE id > ?",
                            (prefix_bytes, after)).fetchall()


def restart_pending(h, joiner, link, version, *, after, binary=None):
    # Inviter is stopped. Wait for a durable upload rather than sleeping or re-running join.
    with subprocess.Popen(cli(joiner, "join", link), env=joiner.env, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True) as request:
        try:
            def requests():
                if request.poll() is not None:
                    out, err = request.communicate()
                    sys.exit(f"{joiner.session}: join exited while inviter was offline: {err or out}")
                return [(tag, v) for _, tag, v in carrier_items(h, after) if v in (b"\x02", b"\x03")]

            pending = until(requests, bool, timeout=20)
            check(pending and {v for _, v in pending} == {version},
                  f"{joiner.session} uploads a v{version[0]} request while inviter is offline")
            joiner = restart(h, joiner, binary=binary)
        finally:
            if request.poll() is None:
                request.kill()
    check(not groups(joiner), f"{joiner.session} is still pending after restart")
    return joiner, {tag for tag, _ in pending}


def delivered(sender, peers, group, text):
    sent = sender.run("send", "--group", group, text)
    for peer in peers:
        event = peer.expect("message", lambda e: e["id"] == sent["id"])
        check((event["group"], event["from"], event["content"]) == (group, sender.fp, text),
              f"{peer.session} receives {sender.session}'s message in the existing room")


def main():
    if not os.environ.get("LMK_LEGACY_BIN") or not os.environ.get("LMK_E2E_BIN"):
        sys.exit("Set LMK_LEGACY_BIN to 0.29.3 and LMK_E2E_BIN to the new binary")
    legacy = os.path.abspath(os.environ["LMK_LEGACY_BIN"])
    helper = os.environ.get("LMK_SELF_SIGNED_BIN") or Path(resolve_bin()).parent / "examples" / f"self_signed{EXE}"
    if not Path(helper).is_file():
        sys.exit(f"Build examples/self_signed or set LMK_SELF_SIGNED_BIN (not found: {helper})")
    version = subprocess.check_output([legacy, "--version"], text=True, timeout=5).strip()
    check(version == "letmeknow 0.29.3", f"legacy relay and clients use 0.29.3 (got {version})")

    with Harness("lmk-e2e-invite-upgrade-") as h:
        print(f"test logs: {h.tmp}")
        h.serve(bin_path=legacy)
        alice = h.listen("alice", bin_path=legacy)
        bob = h.listen("bob", bin_path=legacy)

        # Confirm the new CLI can reach this driver, but cannot make it mint a classical invite.
        probe = subprocess.run(cli(alice, "groups", binary=h.bin), env=alice.env,
                               capture_output=True, text=True, timeout=5)
        check(probe.returncode == 0, f"the new CLI reaches the old driver ({probe.stderr.strip()})")
        refused = subprocess.run(cli(alice, "invite", binary=h.bin), env=alice.env,
                                 capture_output=True, text=True, timeout=5)
        check(refused.returncode > 0 and refused.stderr.strip() and not refused.stdout.strip() and not groups(alice),
              "new CLI refuses to mint an invite via an old driver and does not create a room")

        invite = alice.run("invite")
        group = invite["group"]
        check(invite["link"].startswith(LINK + "18."), "0.29.3 creates a classical link")
        check(bob.run("join", invite["link"])["group"] == group, "0.29.3 clients establish the existing room")
        pending_link = alice.run("invite", "--group", group)["link"]
        unused_link = alice.run("invite", "--group", group)["link"]

        # Both homes cross the upgrade with the old admission already in flight.
        alice_fp = alice.fp
        h.stop(alice)
        carol = h.listen("carol", bin_path=legacy)
        after = max(i for i, _, _ in carrier_items(h))
        carol, _ = restart_pending(h, carol, pending_link, b"\x02", after=after, binary=h.bin)
        offline = bob.run("send", "while alice upgrades")
        alice = h.listen("alice")
        check(alice.fp == alice_fp and groups(alice) == {group}, "inviter upgrades in place with the same identity and room")
        check(alice.expect("message", lambda e: e["id"] == offline["id"])["group"] == group,
              "upgraded inviter catches up on chat from the old member")
        check(until(lambda: groups(carol), lambda gs: gs == {group}) == {group},
              "upgraded joiner resumes its stored classical join without re-opening the link")

        after = max(i for i, _, _ in carrier_items(h))
        hybrid = alice.run("invite", "--group", group)["link"]
        check(hybrid.startswith(LINK + "18h.") and len(hybrid) < 512, "new invitation uses a short hybrid #18h. link")
        pin = base64.urlsafe_b64decode(hybrid.split("#", 1)[1].split(".")[6] + "==")[8:]

        def published():
            return {tag for _, tag, wire in carrier_items(h, after, prefix_bytes=1217)
                    if wire[:1] == b"\x03" and len(wire) == 1217
                    and hashlib.sha256(b"letmeknow hybrid invite public key v3\0" + wire[1:]).digest() == pin}

        key_tags = until(published, bool)
        check(len(key_tags) == 1, "the invite pins the public X-Wing key published to the old relay")
        dave = h.listen("dave", bin_path=legacy)
        refusal = dave.run("join", hybrid, ok=False, timeout=5)
        check("another version" in refusal and not groups(dave), "0.29.3 rejects the hybrid link cleanly")
        stripped = hybrid.replace("#18h.", "#18.", 1)
        check("epoch" in dave.run("join", stripped, ok=False, timeout=5), "0.29.3 rejects a stripped hybrid prefix")
        check(dave.run("join", unused_link)["group"] == group,
              "old joiner consumes an outstanding classical link after the inviter upgrades")

        h.stop(alice)
        erin = h.listen("erin")
        after = max(i for i, _, _ in carrier_items(h))
        erin, request_tags = restart_pending(h, erin, hybrid, b"\x03", after=after)
        alice = h.listen("alice")
        check(alice.fp == alice_fp and groups(alice) == {group}, "hybrid inviter returns to the same room")
        check(until(lambda: groups(erin), lambda gs: gs == {group}) == {group},
              "restarted hybrid joiner is admitted to the old room without re-opening the link")
        check(any(v == b"\x03" and tag not in request_tags | key_tags for _, tag, v in carrier_items(h, after)),
              "unmodified 0.29.3 relay carries the v3 hybrid response as well as the request")

        delivered(erin, [alice, bob, dave], group, "from the hybrid joiner")
        delivered(bob, [erin, alice], group, "from the 0.29.3 member")
        fresh = h.listen("fresh")
        reused = fresh.run("join", hybrid, ok=False, timeout=20)
        check("unknown, used or expired" in reused and not groups(fresh), "a different device cannot reuse the hybrid link")
        h.finish()


if __name__ == "__main__":
    main()
