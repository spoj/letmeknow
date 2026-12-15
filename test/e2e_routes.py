"""Route isolation, sender identity, local delivery and recovery on the real CLI and relay."""
import json
import time
from common import Harness, check, until


def test_routes(h):
    a, b = h.terminal("linux", keep=True), h.terminal("pc")
    sibling = h.terminal("pc", keep=True)
    check(a.ready["groups"] == b.ready["groups"] == sibling.ready["groups"] == [], "fresh listeners report empty memberships")
    group = a.run("invite")
    b.run("join", group["link"])
    members = sibling.run("members", "--all")["members"]
    check(len(members) == 2 and a.ready["device"] != b.ready["device"] == sibling.ready["device"], "three terminals use two memberships")
    check(b.fp != sibling.fp and b.ready["log"] == sibling.ready["log"], "independent addresses share history")
    check("only an admin" in b.run("invite", "--group", group["group"], ok=False), "no invitations from ordinary devices without pre-admissions")
    sibling.run("intro", "build worker")
    matches = until(lambda: a.run("routes")["routes"], lambda entries: any(r["fp"] == sibling.fp for r in entries))
    check({r["fp"]: r["intro"] for r in matches} == {a.fp: "", b.fp: "", sibling.fp: "build worker"}, "signed member directory covers both routes")
    sent = a.run("send", "--to", sibling.fp, "review")
    msg = sibling.printed("message")
    check(msg["id"] == sent["id"] and msg["from"] == a.fp and msg["to"] == [sibling.fp], "routed wake preserves addresses")
    check("cannot restrict" in a.run("send", "--to", sibling.fp, "--only", "secret", ok=False), "route cannot claim recipient privacy")
    check("invalid terminal" in a.run("send", "--to", b.fp + "/extra", "wrong", ok=False), "malformed address rejected")
    content = "same-device file"
    upload = h.write("artifact.txt", content)
    local = sibling.run("send", "--to", b.fp, "--attach", upload, "local")
    got = b.printed("message")
    with open(got["attachment"]["path"], encoding="utf-8") as f:
        check(got["id"] == local["id"] and got["from"] == sibling.fp and f.read() == content, "local peer wakes once and reads the saved file")
    b.run("send", "--reply-to", local["id"], "local reply")
    check(sibling.printed("message")["content"] == "local reply", "reply resolves own device parent")
    saved = a.fp
    h.stop(a)
    sibling.run("send", "--reply-to", msg["id"], "return")
    a = h.terminal("linux", saved)
    check(a.ready["groups"] == [group["group"]], "restarted driver reports its persisted memberships")
    check(a.printed("message")["from"] == sibling.fp, "reply returns to retained inbox after device restart")
    h.stop(sibling)
    a.run("send", "--urgent", "active only")
    check(b.printed("message")["content"] == "active only", "urgent reaches active terminal")
    a.run("send", "--to", sibling.fp, "queued")
    b.expect("message", lambda e: e["content"] == "queued")
    sibling = h.terminal("pc", sibling.fp)
    check(sibling.printed("message")["content"] == "queued", "parked inbox catches up")
    old = b.fp
    # Kill the device during the sibling's print/ack window as on Windows.
    b.kill()
    b.wait()
    h.listeners.remove(b)
    b = h.terminal("pc")
    entries = until(lambda: a.run("routes")["routes"], lambda entries: all(r["fp"] != old for r in entries))
    check(not any(r["fp"] == old for r in entries), "expired introduction withdrawn on takeover")
    a.run("send", "--to", old, "retired")
    a.run("send", "--to", b.fp, "new")
    check(b.printed("message")["content"] == "new", "retired address never wakes replacement")
    a.run("send", "--urgent", "urgent")
    received = [r.printed("message")["content"] for r in [b, sibling]]
    check(received == ["urgent", "urgent"], f"urgent wakes both siblings once {received}")
    time.sleep(0.3)
    check(all(r.lines.empty() for r in [a, b, sibling]), "no extra wakes")
    with open(b.ready["log"], encoding="utf-8") as f:
        check(sum(json.loads(line).get("id") == local["id"] for line in f) == 1, "one copy in shared history")

    # Retiring a kept route removes its inbox and queued messages and prevents future resume.
    h.stop(sibling)
    a.run("send", "--to", sibling.fp, "before retire")
    b.expect("message", lambda e: e["content"] == "before retire")
    retired = b.run("retire", sibling.fp)
    check(retired["retired"] is True and retired["active"] is False, "retire removes parked kept route")
    check(b.run("retire", sibling.fp)["retired"] is False, "retire is idempotent")
    check(not any(s["fp"] == sibling.fp for s in b.run("sessions")["sessions"]), "retired route disappears from sessions")
    check("cannot retire the bare device" in b.run("retire", b.ready["device"], ok=False), "bare device cannot be retired")


def test_bridge(h):
    bridge = h.listen("bridge")
    group = bridge.run("invite")["group"]
    agent = h.terminal("bridge", keep=True)
    other = h.terminal("bridge")
    check(bridge.ready["groups"] == [] and agent.ready["groups"] == other.ready["groups"] == [group],
          "listeners joining an existing driver report its current memberships")
    first = bridge.run("send", "--to", agent.fp, "--group", group, "-", input="one")
    msg = agent.printed("message")
    check(msg["from"] == bridge.fp and msg["to"] == [agent.fp], "bare bridge targets only its local agent")
    agent.run("send", "--to", bridge.fp, "--reply-to", first["id"], "--group", group, "reply")
    reply = bridge.printed("message")
    check(reply["from"] == agent.fp and reply["to"] == ["you"] and reply["reply_to"] == first["id"],
          "local route can reply to the bare bridge")
    agent.run("intro", "worker")
    other.run("intro", "reviewer")
    h.stop(agent)
    sent = bridge.run("send", "--to", agent.fp, "--reply-to", reply["id"], "--group", group, "-", input="paused")
    # The next attach retires the old reader without waiting for the periodic sweep.
    fresh = h.terminal("bridge")
    entries = until(lambda: other.run("routes")["routes"], lambda rows: all(r["fp"] != agent.fp for r in rows))
    check({r["fp"] for r in entries} == {other.fp}, "only the active introduction survives retirement")
    agent = h.terminal("bridge", agent.fp)
    check(agent.printed("message")["id"] == sent["id"], "parked agent receives a bridge reply")
    time.sleep(0.3)
    check(all(r.lines.empty() for r in [bridge, agent, other, fresh]), "no echo, duplicate reply or unrelated wake")


def test_final_reply(h):
    admin, bare = h.listen("manager"), h.listen("departing")
    invite = admin.run("invite")
    bare.run("join", invite["link"])
    agent = h.terminal("departing", keep=True)
    parent = agent.run("send", "--to", admin.fp, "before removal")["id"]
    admin.printed("message", lambda msg: msg["id"] == parent)
    h.stop(agent)
    h.stop(bare)
    final = admin.run("send", "--reply-to", parent, "last reply")["id"]
    group = until(lambda: admin.run("groups")["groups"][0], lambda g: not g.get("only_here"))
    check(not group.get("only_here"), "last reply was uploaded before removal")
    admin.run("remove", bare.fp)
    bare = h.listen("departing")
    check(bare.lines.get(timeout=20)["type"] == "removed", "bare device receives removal without a misplaced reply")
    resumed = h.terminal("departing", agent.fp)
    check(resumed.printed("message")["id"] == final, "final reply reaches the parked terminal after removal")
    time.sleep(0.3)
    check(bare.lines.empty() and resumed.lines.empty(), "no extra wake after removal")


def test_machine_reader(h):
    service = h.listen("service", env={**h.env, "LETMEKNOW_FULL_CONTENT": "1", "LETMEKNOW_JSON_ERRORS": "1"})
    service.run("invite")
    terminal = h.terminal("service")
    text = "long response 🐈" * 22000
    terminal.run("send", "--to", service.fp, "-", input=text)
    event = service.printed("message")
    check(event.get("content") == text and not event.get("truncated"), "machine reader receives the complete message")
    service.run("send", "--to", terminal.fp, "-", input=text)
    check(terminal.printed("message").get("truncated"), "the same driver still shortens ordinary terminal output")
    errors = [("--reply-to", "abcdef", "invalid_reply_reference"), ("--reply-to", "not-hex!", "invalid_reply_reference"), ("--to", "missing", "unknown_member")]
    for flag, arg, code in errors:
        result = json.loads(service.run("send", flag, arg, "check", ok=False))
        check(result.get("code") == code and result.get("error"), "preflight rejection reports " + code)
    check("no message has an id" in terminal.run("send", "--reply-to", "abcdef", "check", ok=False),
          "human CLI diagnostics remain readable")
    check("cannot attach to terminal" in terminal.run("attach", ok=False),
          "attach rejects terminal route addresses clearly")


def test_detached_takeover(h):
    # A detached bare-device service can start while a terminal drives the device and take over on exit.
    term = h.terminal("daemon")
    group = term.run("invite")["group"]
    detached = h.listen("daemon", listen_args=("--detached",))
    check(detached.ready["fp"] == term.ready["device"] and detached.ready["groups"] == [group],
          "detached listener shares an existing terminal driver")
    h.stop(term)
    groups = until(
        lambda: detached.run("groups", ok=False),
        lambda res: isinstance(res, dict) and any(g["group"] == group for g in res.get("groups", [])),
    )
    check(isinstance(groups, dict) and groups["groups"][0]["group"] == group,
          "detached listener takes over the device driver when the terminal exits")


if __name__ == "__main__":
    with Harness("lmk-routes-") as harness:
        harness.serve()
        test_routes(harness)
        test_bridge(harness)
        test_final_reply(harness)
        test_machine_reader(harness)
        test_detached_takeover(harness)
        harness.finish()
