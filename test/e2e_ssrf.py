#!/usr/bin/env python3
"""E2E verification of default PublicOnly SSRF egress protection (without LETMEKNOW_ALLOW_LOCAL_CARRIER=1).
LMK_E2E_BIN tests an already-built native artifact."""
import socket, subprocess, threading, time
import common
from common import check


def main():
    with common.Harness("lmk-e2e-ssrf-") as h:
        server = h.serve(configure_env=False)

        # 1. Default PublicOnly (NO LETMEKNOW_ALLOW_LOCAL_CARRIER) MUST fail closed on `localhost:<port>`.
        public_env = {
            **h.base_env,
            "LETMEKNOW_CA": server.cert,
            "LETMEKNOW_MEMBERSHIP": server.domain,
            "LETMEKNOW_HOME": h.home("bob_public_only"),
        }
        assert "LETMEKNOW_ALLOW_LOCAL_CARRIER" not in public_env
        res_localhost = subprocess.run(
            [h.bin, "listen"], env=public_env, capture_output=True, text=True, encoding="utf-8", timeout=15,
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
            **h.base_env,
            "LETMEKNOW_CA": server.cert,
            "LETMEKNOW_MEMBERSHIP": f"127.0.0.1:{canary_port}",
            "LETMEKNOW_HOME": h.home("canary_public_only"),
        }
        res_canary = subprocess.run(
            [h.bin, "listen"], env=canary_env, capture_output=True, text=True, encoding="utf-8", timeout=15,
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
            **h.base_env,
            "LETMEKNOW_CA": server.cert,
            "LETMEKNOW_MEMBERSHIP": server.domain,
            "LETMEKNOW_ALLOW_LOCAL_CARRIER": "1",
        }
        alice = h.listen("alice_local", env=local_env)

        for label, url in (
            ("cloud metadata IP", "https://169.254.169.254"),
            (".internal", "https://metadata.google.internal"),
            ("raw 127.0.0.1 IP literal", f"https://127.0.0.1:{canary_port}"),
        ):
            err = alice.run("invite", "--carrier", url, ok=False)
            check(
                bool(err) and "unrecognized" not in err.lower(),
                f"{label} carrier URL rejected ({err.strip()})",
            )

        h.finish()


if __name__ == "__main__":
    main()
