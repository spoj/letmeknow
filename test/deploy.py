#!/usr/bin/env python3
"""Execute rollout shells with structured gh metadata and a backend /health + /sf/1/watch double."""
import copy, io, json, os, pathlib, re, subprocess, sys, tarfile, tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
VERSION = re.search(r'^version = "(.+)"', (ROOT / "Cargo.toml").read_text(), re.M).group(1)
REPO, TAG, SHA = "spoj/letmeknow", f"v{VERSION}", "a" * 40
BACKEND = {
    "domain": "relay.example.com",
    "directory": {
        "key": "11" * 32,
        "carriers": ["https://relay.example.com"],
    },
}
RUN = {"name": "release", "path": ".github/workflows/release.yml", "workflow_id": 17,
       "repository": {"full_name": REPO}, "head_repository": {"full_name": REPO},
       "status": "completed", "conclusion": "success", "event": "push", "head_branch": TAG, "head_sha": SHA}

# Static checks on the checked-in production deploy configuration.
prod_backend = json.loads((ROOT / "deploy/backend.json").read_text())
assert prod_backend["domain"] == "relay.letmeknow.dev", prod_backend
assert re.fullmatch(r"[0-9a-f]{64}", prod_backend["directory"]["key"]), prod_backend
assert prod_backend["directory"].get("carriers") == ["https://relay.letmeknow.dev"], prod_backend

prod_service = (ROOT / "deploy/letmeknow.service").read_text()
for required in [
    "--domain @DOMAIN@",
    "--membership=true",
    "--carrier=true",
    "--disk 2048",
    "--mib-at-once-in-all 64",
    "--sources 32768",
    "--max-connections 1024",
    "--sf-disk 3072",
    "--sf-min-free 1024",
    "--sf-mib-at-once 48",
    "--sf-mib-at-once-in-all 128",
    "--sf-watches-total 2048",
    "UMask=0077\n",
    "MemoryHigh=700M\n",
    "MemoryMax=850M\n",
    "CapabilityBoundingSet=CAP_NET_BIND_SERVICE\n",
    "Environment=RUST_LOG=off,letmeknow=info,lmk_serve=info,lmk_membership=info\n",
    "LimitNOFILE=65536",
    "NoNewPrivileges=yes\n",
    "PrivateTmp=yes\n",
    "ProtectKernelTunables=yes\n",
    "ProtectKernelModules=yes\n",
    "ProtectControlGroups=yes\n",
    "RestrictNamespaces=yes\n",
    "LockPersonality=yes\n",
]:
    assert required in prod_service, f"missing {required!r} in deploy/letmeknow.service"
for forbidden in ["--iroh-relay", "iroh_relay", "--qad-port", "--web"]:
    assert forbidden not in prod_service, f"unexpected {forbidden!r} in deploy/letmeknow.service"

# Static checks on GitHub Actions release/CI least-privilege and SHA pinning (C-M2).
for wf_name in ("ci.yml", "release.yml", "audit.yml"):
    wf_text = (ROOT / ".github/workflows" / wf_name).read_text()
    top = wf_text.split("\njobs:\n", 1)[0]
    assert re.search(r"(?m)^permissions:\n  contents: read\n", top), f"{wf_name}: missing top-level contents: read"
    assert "write" not in top, f"{wf_name}: top-level permissions must not grant write"
    for uses in re.findall(r"(?m)^\s+-?\s*uses:\s*([^\s#]+)", wf_text):
        if uses.startswith("./"):
            continue
        assert re.fullmatch(r"[^@]+@[0-9a-f]{40}", uses), f"{wf_name}: unpinned action {uses!r}"
    for checkout_block in re.findall(r"(?m)^([ \t]*)- uses: actions/checkout@[0-9a-f]{40}.*\n((?:\1  .*\n)*)", wf_text):
        assert "persist-credentials: false" in checkout_block[1], f"{wf_name}: checkout missing persist-credentials: false"
release_wf = (ROOT / ".github/workflows/release.yml").read_text()
id_token_jobs = re.findall(r"(?m)^  ([a-z0-9_-]+):\n(?:    .*\n)*?    permissions:\n(?:      .*\n)*?      id-token: write\n", release_wf)
assert id_token_jobs == ["publish"], f"release.yml: id-token: write must belong only to publish, got {id_token_jobs}"

print("ok - deploy/backend.json, deploy/letmeknow.service, and workflows match 0.28 config")

MOCK = r'''
import json, os, pathlib, shutil, subprocess, sys
name = pathlib.Path(sys.argv[0]).name
with open(os.environ["MOCK_LOG"], "a") as f:
    f.write(json.dumps([name, *sys.argv[1:]]) + "\n")
if name == "git":
    assert sys.argv[1:] == ["rev-parse", "HEAD"]
    print("a" * 40)
elif name == "gh":
    if sys.argv[1] == "api":
        print(json.dumps(json.loads(os.environ["MOCK_METADATA"])[sys.argv[2]]))
    else:
        assert sys.argv[1:3] == ["run", "download"]
        assert sys.argv[sys.argv.index("--repo") + 1] == "spoj/letmeknow"
        assert sys.argv[3] == "123"
        artifact = sys.argv[sys.argv.index("--name") + 1]
        dest = pathlib.Path(sys.argv[sys.argv.index("--dir") + 1])
        dest.mkdir(parents=True, exist_ok=True)
        assert artifact == "archive-x86_64-unknown-linux-musl"
        shutil.copy(os.environ["MOCK_ARCHIVE"], dest / f"letmeknow-{os.environ['RELEASE_TAG']}-x86_64-unknown-linux-musl.tar.gz")
elif name == "ssh" and "litestream" in sys.argv[-1]:
    prelude = 'systemctl() { [ "$MOCK_LITESTREAM" = "$1" ]; }; id() { return 0; }; test() { return 0; }; '
    sys.exit(subprocess.run(["sh", "-c", prelude + sys.argv[-1]]).returncode)
elif name == "ssh" and "systemctl enable letmeknow" in sys.argv[-1]:
    if os.environ.get("MOCK_INSTALL_FAIL") == "1":
        sys.exit(1)
elif name == "scp" and sys.argv[-1].endswith("letmeknow.service.new"):
    unit = pathlib.Path(sys.argv[-2]).read_text()
    assert "--web" not in unit and "--iroh-relay" not in unit and "iroh_relay" not in unit
    assert "--domain relay.example.com" in unit
    assert "--membership=true" in unit and "--carrier=true" in unit and "--sf-mib-at-once 48" in unit
    assert "--sources 32768" in unit and "--max-connections 1024" in unit
elif name == "curl" and sys.argv[-1].endswith("/.well-known/letmeknow.json"):
    assert sys.argv[-1] == "https://relay.example.com/.well-known/letmeknow.json"
    print(os.environ["MOCK_DIRECTORY"])
elif name == "curl" and sys.argv[-1].endswith("/sf/1/watch"):
    assert "-X" in sys.argv and sys.argv[sys.argv.index("-X") + 1] == "POST", sys.argv
    assert "--data" in sys.argv and sys.argv[sys.argv.index("--data") + 1] == "{}", sys.argv
    assert "-fsS" not in sys.argv, "400 probe must not use curl -f"
    print(os.environ.get("MOCK_WATCH_CODE", "400"), end="")
elif name == "curl":
    assert sys.argv[-1] == "https://relay.example.com/health", sys.argv
    if os.environ["MOCK_PROBE"] == "fail":
        sys.exit(22)
    version = "0.15.1" if os.environ["MOCK_PROBE"] == "stale" else os.environ["RELEASE_TAG"].removeprefix("v")
    health = {"version": version, "membership": "11" * 32}
    if os.environ.get("MOCK_LEGACY_HEALTH") != "1":
        health["roles"] = {
            "membership": True,
            "carrier": os.environ.get("MOCK_CARRIER_ROLE", "1") == "1",
        }
    print(json.dumps(health))
'''

with tempfile.TemporaryDirectory(prefix="lmk-deploy-test-") as directory:
    tmp = pathlib.Path(directory)
    executable = (f"#!{sys.executable}\n" + MOCK).encode()
    for name in ["gh", "ssh", "scp", "git", "curl"]:
        path = tmp / name
        path.write_bytes(executable)
        path.chmod(0o755)
    archive = tmp / "release.tar.gz"
    with tarfile.open(archive, "w:gz") as tar:
        for name, data in [("release/letmeknow", executable),
                           ("release/letmeknow.service", (ROOT / "deploy/letmeknow.service").read_bytes()),
                           ("release/backend.json", json.dumps(BACKEND).encode())]:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o755 if name.endswith("/letmeknow") else 0o644
            tar.addfile(info, io.BytesIO(data))
    cases = [
        ("failed publication", {"conclusion": "failure"}, SHA, "disabled", False),
        ("incomplete publication", {"status": "in_progress"}, SHA, "disabled", False),
        ("copied workflow named release", {"workflow_id": 18, "path": ".github/workflows/copy.yml"}, SHA, "disabled", False),
        ("renamed canonical display label", {"name": "publish binaries"}, SHA, "disabled", True),
        ("wrong event", {"event": "workflow_dispatch"}, SHA, "disabled", False),
        ("wrong tag", {"head_branch": "v0.15.1"}, SHA, "disabled", False),
        ("wrong SHA", {"head_sha": "c" * 40}, SHA, "disabled", False),
        ("wrong repository", {"repository": {"full_name": "elsewhere/letmeknow"}}, SHA, "disabled", False),
        ("fork source", {"head_repository": {"full_name": "elsewhere/letmeknow"}}, SHA, "disabled", False),
        ("moved tag", {}, "d" * 40, "disabled", False),
        ("active replication", {}, SHA, "is-active", True),
        ("enabled replication", {}, SHA, "is-enabled", True),
        ("reviewed release", {}, SHA, "disabled", True),
        ("backend unreachable", {}, SHA, "disabled", True),
        ("backend runs another version", {}, SHA, "disabled", True),
        ("carrier watch 404", {}, SHA, "disabled", True),
        ("carrier role disabled", {}, SHA, "disabled", True),
        ("service failed to start", {}, SHA, "disabled", True),
        ("wrong installation domain", {}, SHA, "disabled", True),
    ]
    for index, (name, changes, tag_sha, litestream, accepted) in enumerate(cases):
        selected = {**copy.deepcopy(RUN), **changes}
        metadata = {
            f"repos/{REPO}/actions/workflows/release.yml": {"id": 17, "path": ".github/workflows/release.yml"},
            f"repos/{REPO}/actions/runs/123": selected,
            f"repos/{REPO}/git/ref/tags/{TAG}": {"object": {"type": "tag", "sha": "b" * 40}},
            f"repos/{REPO}/git/tags/{'b' * 40}": {"object": {"type": "commit", "sha": tag_sha}},
        }
        work = tmp / str(index)
        work.mkdir()
        (work / "deploy").symlink_to(ROOT / "deploy", target_is_directory=True)
        log = work / "calls.jsonl"
        log.write_text("")
        probe = {
            "backend unreachable": "fail",
            "backend runs another version": "stale",
            "carrier watch 404": "watch_404",
            "carrier role disabled": "no_carrier_role",
            "service failed to start": "install_fail",
        }.get(name, "ok")
        env = {**os.environ, "PATH": str(tmp) + os.pathsep + os.environ["PATH"],
               "MOCK_LOG": str(log), "MOCK_ARCHIVE": str(archive),
               "MOCK_METADATA": json.dumps(metadata), "MOCK_LITESTREAM": litestream, "MOCK_PROBE": probe,
               "MOCK_WATCH_CODE": "404" if probe == "watch_404" else "400",
               "MOCK_CARRIER_ROLE": "0" if probe == "no_carrier_role" else "1",
               "MOCK_INSTALL_FAIL": "1" if probe == "install_fail" else "0",
               "MOCK_DIRECTORY": json.dumps(BACKEND["directory"]), "RELEASE_TAG": TAG}
        domain = "wrong.example.com" if name == "wrong installation domain" else "relay.example.com"
        command = ["sh", str(ROOT / "deploy/deploy.sh"), "mock-host", domain, REPO, "123", TAG, SHA]
        result = subprocess.run(command, cwd=work, env=env, capture_output=True, text=True, timeout=10)
        preflight = accepted and litestream == "disabled" and name != "wrong installation domain"
        ok = preflight and probe == "ok"
        assert (result.returncode == 0) == ok, (name, result.stdout, result.stderr)
        calls = [json.loads(line) for line in log.read_text().splitlines()]
        downloads = [call for call in calls if call[:3] == ["gh", "run", "download"]]
        uploads = [call for call in calls if call[0] == "scp"]
        probes = [call for call in calls if call[0] == "curl"]
        ssh_calls = [call for call in calls if call[0] == "ssh"]
        assert len(downloads) == int(accepted), calls
        assert len(uploads) == (2 if preflight else 0), calls
        expected_probes = 0 if (not preflight or probe == "install_fail") else (3 if probe in ("ok", "watch_404") else 1)
        assert len(probes) == expected_probes, (name, probes)
        if preflight and not ok:
            assert len(ssh_calls) == 3, (name, ssh_calls)
            install_cmd = ssh_calls[1][-1]
            rollback_cmd = ssh_calls[-1][-1]
            install_attempt = re.search(r"attempt='([0-9a-f]{16})'", install_cmd)
            rollback_attempt = re.search(r"attempt='([0-9a-f]{16})'", rollback_cmd)
            assert install_attempt and rollback_attempt and install_attempt.group(1) == rollback_attempt.group(1), (
                install_cmd, rollback_cmd
            )
            assert 'if [ -f "${bin_bk}.replaced" ] && [ -f "$bin_bk" ]; then' in rollback_cmd, rollback_cmd
            assert 'mv -f "$bin_bk" "$bin"' in rollback_cmd, rollback_cmd
            assert 'if [ -f "${unit_bk}.replaced" ] && [ -f "$unit_bk" ]; then' in rollback_cmd, rollback_cmd
            assert 'mv -f "$unit_bk" "$unit"' in rollback_cmd, rollback_cmd
            assert 'if [ "$restored" -eq 1 ]; then' in rollback_cmd, rollback_cmd
            assert "systemctl restart letmeknow" in rollback_cmd, rollback_cmd
        if ok:
            assert SHA in result.stdout and TAG in result.stdout and '"workflow_id": 17' in result.stdout
            evidence = json.loads(result.stdout.splitlines()[-1])
            assert evidence == {
                "version": VERSION,
                "membership": BACKEND["directory"]["key"],
                "domain": BACKEND["domain"],
                "carriers": BACKEND["directory"]["carriers"],
            }, evidence
            assert uploads[0][-1] == "mock-host:/usr/local/bin/letmeknow.new"
            assert uploads[1][-1] == "mock-host:/etc/systemd/system/letmeknow.service.new"
            assert len(ssh_calls) == 3, ssh_calls
            install = ssh_calls[1]
            cleanup = ssh_calls[2]
            install_attempt = re.search(r"attempt='([0-9a-f]{16})'", install[-1])
            cleanup_attempt = re.search(r"attempt='([0-9a-f]{16})'", cleanup[-1])
            assert install_attempt and cleanup_attempt and install_attempt.group(1) == cleanup_attempt.group(1), (
                install, cleanup
            )
            install_lines = [line.strip() for line in install[-1].splitlines()]
            assert install_lines[1:] == [
                "set -eu",
                "bin=/usr/local/bin/letmeknow",
                "unit=/etc/systemd/system/letmeknow.service",
                'bin_bk="${bin}.prev.${attempt}"',
                'unit_bk="${unit}.prev.${attempt}"',
                'chmod 755 "${bin}.new"',
                'chmod 644 "${unit}.new"',
                'if [ -f "$bin" ]; then',
                'cp -p "$bin" "${bin_bk}.tmp"',
                "fi",
                'if [ -f "$unit" ]; then',
                'cp -p "$unit" "${unit_bk}.tmp"',
                "fi",
                'if [ -f "${bin_bk}.tmp" ]; then',
                'mv -f "${bin_bk}.tmp" "$bin_bk"',
                "fi",
                'if [ -f "${unit_bk}.tmp" ]; then',
                'mv -f "${unit_bk}.tmp" "$unit_bk"',
                "fi",
                'mv -f "${bin}.new" "$bin"',
                ': > "${bin_bk}.replaced"',
                'mv -f "${unit}.new" "$unit"',
                ': > "${unit_bk}.replaced"',
                "systemctl daemon-reload",
                "systemctl enable letmeknow",
                "systemctl restart letmeknow",
                "systemctl is-active --quiet letmeknow",
            ], install
            assert 'rm -f "${bin}.new" "${unit}.new"' in cleanup[-1], cleanup
            assert calls.index(probes[0]) > calls.index(install)
            assert calls.index(cleanup) > calls.index(probes[-1])
        print(f"ok - {name}, deployment={ok}")

    # Real-filesystem rollback behavior tests executing the actual install/rollback/cleanup shell bodies
    # from deploy/deploy.sh against a sandboxed temp directory.
    deploy_src = (ROOT / "deploy/deploy.sh").read_text()
    def extract_ssh_script(anchor):
        idx = deploy_src.index(anchor)
        m = re.search(r'"attempt=\'\$attempt\'"\'\n(.*?)\n\s*\'', deploy_src[idx:], re.S)
        assert m, anchor
        return m.group(1)

    install_body = extract_ssh_script('if ! ssh "$host"')
    rollback_body = extract_ssh_script('rollback() {')
    cleanup_body = extract_ssh_script('cleanup_attempt() {')

    def run_remote(body, root, attempt, extra_prelude=""):
        bin_dir = root / "usr/local/bin"
        unit_dir = root / "etc/systemd/system"
        bin_dir.mkdir(parents=True, exist_ok=True)
        unit_dir.mkdir(parents=True, exist_ok=True)
        patched = (
            body
            .replace("bin=/usr/local/bin/letmeknow", f"bin={bin_dir / 'letmeknow'}")
            .replace("unit=/etc/systemd/system/letmeknow.service", f"unit={unit_dir / 'letmeknow.service'}")
        )
        sc_log = root / "systemctl.log"
        prelude = (
            f"attempt='{attempt}'\n"
            f'systemctl() {{ echo "$*" >> "{sc_log}"; }}\n'
            + extra_prelude
        )
        return subprocess.run(["sh", "-c", prelude + patched], capture_output=True, text=True, timeout=10)

    # Case A: stale .prev files exist + failure before swap (missing staged unit at second chmod).
    case_a = tmp / "fs-pre-swap-fail"
    (case_a / "usr/local/bin").mkdir(parents=True)
    (case_a / "etc/systemd/system").mkdir(parents=True)
    (case_a / "usr/local/bin/letmeknow").write_text("running-bin")
    (case_a / "usr/local/bin/letmeknow.prev").write_text("stale-bin")
    (case_a / "usr/local/bin/letmeknow.new").write_text("new-bin")
    (case_a / "etc/systemd/system/letmeknow.service").write_text("running-unit")
    (case_a / "etc/systemd/system/letmeknow.service.prev").write_text("stale-unit")
    # Deliberately omit letmeknow.service.new so second chmod fails before backup/swap.
    assert run_remote(install_body, case_a, "aaaa1111bbbb2222").returncode != 0
    assert run_remote(rollback_body, case_a, "aaaa1111bbbb2222").returncode == 0
    assert (case_a / "usr/local/bin/letmeknow").read_text() == "running-bin"
    assert (case_a / "etc/systemd/system/letmeknow.service").read_text() == "running-unit"
    assert not (case_a / "usr/local/bin/letmeknow.new").exists()
    assert not (case_a / "systemctl.log").exists(), "pre-swap failure must not restart service"
    print("ok - rollback ignores stale .prev and skips restart on pre-swap chmod failure")

    # Case B: failure during cp -p (incomplete backup) leaves running targets untouched and cleans .tmp.
    case_b = tmp / "fs-cp-fail"
    (case_b / "usr/local/bin").mkdir(parents=True)
    (case_b / "etc/systemd/system").mkdir(parents=True)
    (case_b / "usr/local/bin/letmeknow").write_text("running-bin")
    (case_b / "usr/local/bin/letmeknow.new").write_text("new-bin")
    (case_b / "etc/systemd/system/letmeknow.service").write_text("running-unit")
    (case_b / "etc/systemd/system/letmeknow.service.new").write_text("new-unit")
    fail_second_cp = 'cp() { case "$3" in *service.prev*) echo partial > "$3"; return 1;; *) command cp "$@";; esac; }\n'
    assert run_remote(install_body, case_b, "bbbb2222cccc3333", fail_second_cp).returncode != 0
    assert run_remote(rollback_body, case_b, "bbbb2222cccc3333").returncode == 0
    assert (case_b / "usr/local/bin/letmeknow").read_text() == "running-bin"
    assert (case_b / "etc/systemd/system/letmeknow.service").read_text() == "running-unit"
    assert not list((case_b / "usr/local/bin").glob("*.prev.*"))
    assert not list((case_b / "etc/systemd/system").glob("*.prev.*"))
    assert not (case_b / "systemctl.log").exists(), "failed cp must not restart service"
    print("ok - rollback ignores incomplete backup on cp failure and cleans temp files")

    # Case C: failure after bin swap but before unit swap restores ONLY bin and restarts service.
    case_c = tmp / "fs-partial-swap-fail"
    (case_c / "usr/local/bin").mkdir(parents=True)
    (case_c / "etc/systemd/system").mkdir(parents=True)
    (case_c / "usr/local/bin/letmeknow").write_text("running-bin")
    (case_c / "usr/local/bin/letmeknow.new").write_text("new-bin")
    (case_c / "etc/systemd/system/letmeknow.service").write_text("running-unit")
    (case_c / "etc/systemd/system/letmeknow.service.new").write_text("new-unit")
    fail_unit_mv = 'mv() { case "$2" in *service.new) return 1;; *) command mv "$@";; esac; }\n'
    assert run_remote(install_body, case_c, "cccc3333dddd4444", fail_unit_mv).returncode != 0
    assert (case_c / "usr/local/bin/letmeknow").read_text() == "new-bin"
    assert (case_c / "etc/systemd/system/letmeknow.service").read_text() == "running-unit"
    assert run_remote(rollback_body, case_c, "cccc3333dddd4444").returncode == 0
    assert (case_c / "usr/local/bin/letmeknow").read_text() == "running-bin"
    assert (case_c / "etc/systemd/system/letmeknow.service").read_text() == "running-unit"
    assert not list((case_c / "usr/local/bin").glob("*.prev.*"))
    assert not list((case_c / "etc/systemd/system").glob("*.prev.*"))
    assert "restart letmeknow" in (case_c / "systemctl.log").read_text()
    print("ok - rollback restores only replaced bin on partial swap failure")

    # Case D: post-swap verification failure restores both targets; successful deploy cleans up attempt backups.
    case_d = tmp / "fs-post-swap-fail"
    (case_d / "usr/local/bin").mkdir(parents=True)
    (case_d / "etc/systemd/system").mkdir(parents=True)
    (case_d / "usr/local/bin/letmeknow").write_text("running-bin")
    (case_d / "usr/local/bin/letmeknow.new").write_text("new-bin")
    (case_d / "etc/systemd/system/letmeknow.service").write_text("running-unit")
    (case_d / "etc/systemd/system/letmeknow.service.new").write_text("new-unit")
    assert run_remote(install_body, case_d, "dddd4444eeee5555").returncode == 0
    assert (case_d / "usr/local/bin/letmeknow").read_text() == "new-bin"
    assert (case_d / "etc/systemd/system/letmeknow.service").read_text() == "new-unit"
    assert run_remote(rollback_body, case_d, "dddd4444eeee5555").returncode == 0
    assert (case_d / "usr/local/bin/letmeknow").read_text() == "running-bin"
    assert (case_d / "etc/systemd/system/letmeknow.service").read_text() == "running-unit"
    assert not list((case_d / "usr/local/bin").glob("*.prev.*"))
    assert not list((case_d / "etc/systemd/system").glob("*.prev.*"))

    case_e = tmp / "fs-success-cleanup"
    (case_e / "usr/local/bin").mkdir(parents=True)
    (case_e / "etc/systemd/system").mkdir(parents=True)
    (case_e / "usr/local/bin/letmeknow").write_text("running-bin")
    (case_e / "usr/local/bin/letmeknow.new").write_text("new-bin")
    (case_e / "etc/systemd/system/letmeknow.service").write_text("running-unit")
    (case_e / "etc/systemd/system/letmeknow.service.new").write_text("new-unit")
    assert run_remote(install_body, case_e, "eeee5555ffff6666").returncode == 0
    assert run_remote(cleanup_body, case_e, "eeee5555ffff6666").returncode == 0
    assert (case_e / "usr/local/bin/letmeknow").read_text() == "new-bin"
    assert (case_e / "etc/systemd/system/letmeknow.service").read_text() == "new-unit"
    assert not list((case_e / "usr/local/bin").glob("*.prev.*"))
    assert not list((case_e / "etc/systemd/system").glob("*.prev.*"))
    print("ok - post-swap rollback restores both targets and success cleans up per-attempt backups")

    # Rollback safety: deploy/check-backend.py against a v0.26.7-style backend.json without `carriers`
    # and a v0.26.7 /health response without `roles`.
    rollback_dir = tmp / "rollback"
    rollback_dir.mkdir()
    rollback_cfg = rollback_dir / "backend.json"
    rollback_backend = {"domain": "relay.example.com", "directory": {"key": "11" * 32}}
    rollback_cfg.write_text(json.dumps(rollback_backend))
    rollback_log = rollback_dir / "calls.jsonl"
    rollback_log.write_text("")
    rollback_env = {
        **os.environ,
        "PATH": str(tmp) + os.pathsep + os.environ["PATH"],
        "MOCK_LOG": str(rollback_log),
        "MOCK_PROBE": "ok",
        "MOCK_LEGACY_HEALTH": "1",
        "MOCK_DIRECTORY": json.dumps(rollback_backend["directory"]),
        "RELEASE_TAG": "v0.26.7",
    }
    res = subprocess.run(
        [sys.executable, str(ROOT / "deploy/check-backend.py"), str(rollback_cfg), "v0.26.7"],
        env=rollback_env, capture_output=True, text=True, timeout=10,
    )
    assert res.returncode == 0, (res.stdout, res.stderr)
    rb_calls = [json.loads(line) for line in rollback_log.read_text().splitlines()]
    assert len(rb_calls) == 2 and not any("/sf/1/watch" in c[-1] for c in rb_calls), rb_calls
    assert json.loads(res.stdout) == {"version": "0.26.7", "membership": "11" * 32, "domain": "relay.example.com"}
    print("ok - check-backend.py handles v0.26.7 rollback backend.json without carriers")

    # Split-host Phase 3: membership host has carrier=false and advertises an external carrier URL.
    split_dir = tmp / "split"
    split_dir.mkdir()
    split_cfg = split_dir / "backend.json"
    split_backend = {
        "domain": "relay.example.com",
        "directory": {"key": "11" * 32, "carriers": ["https://sf1.example.com"]},
    }
    split_cfg.write_text(json.dumps(split_backend))
    split_log = split_dir / "calls.jsonl"
    split_log.write_text("")
    split_env = {
        **os.environ,
        "PATH": str(tmp) + os.pathsep + os.environ["PATH"],
        "MOCK_LOG": str(split_log),
        "MOCK_PROBE": "ok",
        "MOCK_CARRIER_ROLE": "0",
        "MOCK_WATCH_CODE": "400",
        "MOCK_DIRECTORY": json.dumps(split_backend["directory"]),
        "RELEASE_TAG": TAG,
    }
    res = subprocess.run(
        [sys.executable, str(ROOT / "deploy/check-backend.py"), str(split_cfg), TAG],
        env=split_env, capture_output=True, text=True, timeout=10,
    )
    assert res.returncode == 0, (res.stdout, res.stderr)
    sp_calls = [json.loads(line) for line in split_log.read_text().splitlines()]
    assert len(sp_calls) == 3 and sp_calls[2][-1] == "https://sf1.example.com/sf/1/watch", sp_calls
    print("ok - check-backend.py handles split-host carrier advertisement")

# deploy/release.sh, from a clean main pushed to a bare origin: the commit carries the version and any pins, the tag is
# pushed, and a run again after the tag makes no commit and runs a failed run's failed jobs again.
RELEASE_MOCK = r"""
import os, pathlib, sys
name = pathlib.Path(sys.argv[0]).name
if os.environ.get("MOCK_FAIL") == name:
    sys.exit(1)
run = pathlib.Path(os.environ["MOCK_RUN"])
if name == "gh" and sys.argv[1:3] == ["run", "view"]:
    print(run.read_text())
elif name == "gh" and sys.argv[1:3] == ["run", "rerun"]:
    run.write_text("")
elif name == "gh" and sys.argv[1:3] == ["run", "watch"] and run.read_text():
    sys.exit(1)
if name == "gh" and sys.argv[1:3] == ["repo", "view"]:
    print("spoj/letmeknow")
elif name == "gh" and sys.argv[1:3] == ["run", "list"]:
    print(123)
elif name == "npm":
    print(sys.argv[2].rsplit("@", 1)[1])
"""
PIN_FILES = ["README.md", "SKILL.md", "site/index.html", "AGENTS.md"]


def git(*args, cwd):
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True).stdout


def release(tmp, before, version, mock_dir, fail_first=None):
    tmp = tmp / f"{before}-{version}-{fail_first}"
    tmp.mkdir()
    origin, work = tmp / "origin.git", tmp / "work"
    git("init", "-q", "--bare", "-b", "main", str(origin), cwd=tmp)
    (work / "deploy").mkdir(parents=True)
    (work / "site").mkdir(parents=True)
    (work / "deploy/release.sh").write_bytes((ROOT / "deploy/release.sh").read_bytes())
    (work / "deploy/release-run.py").write_text("")
    (work / "Cargo.toml").write_text(f'[workspace.package]\nversion = "{before}"\n')
    for name in PIN_FILES:
        (work / name).write_text(f"@letmeknow/cli@{before.rsplit('.', 1)[0]}\n")
    git("init", "-q", "-b", "main", cwd=work)
    git("config", "user.name", "test", cwd=work)
    git("config", "user.email", "test@example.com", cwd=work)
    git("remote", "add", "origin", str(origin), cwd=work)
    git("add", "-A", cwd=work)
    git("commit", "-qm", "before", cwd=work)
    git("push", "-q", "origin", "main", cwd=work)
    notes = tmp / "notes.md"
    notes.write_text("notes\n")
    run = tmp / "run"
    run.write_text("failure" if fail_first == "run" else "")
    env = {**os.environ, "PATH": str(mock_dir) + os.pathsep + os.environ["PATH"], "MOCK_RUN": str(run)}
    if fail_first:
        failed = subprocess.run(["sh", "deploy/release.sh", version, str(notes)], cwd=work,
                                env={**env, "MOCK_FAIL": fail_first}, capture_output=True, text=True, timeout=60)
        assert failed.returncode != 0, (version, failed.stdout, failed.stderr)
    result = subprocess.run(["sh", "deploy/release.sh", version, str(notes)], cwd=work, env=env, capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, (version, result.stdout, result.stderr)
    tagged = git("rev-parse", f"v{version}^{{commit}}", cwd=origin).strip()
    assert git("rev-parse", "main", cwd=origin).strip() == tagged, version
    assert f"v{version} {tagged}" in result.stdout, result.stdout
    minor = version.rsplit(".", 1)[0]
    patch = version.endswith(".0")
    pinned = minor if patch else before.rsplit(".", 1)[0]
    pins = {name: git("show", f"main:{name}", cwd=origin) for name in PIN_FILES}
    assert f'version = "{version}"' in git("show", "main:Cargo.toml", cwd=origin), version
    assert pins == {name: f"@letmeknow/cli@{pinned}\n" for name in PIN_FILES}, pins
    assert ("MINOR = \"" + minor + "\"" in result.stdout) == patch, result.stdout
    assert (f"@letmeknow/cli@{minor} in hooks/letmeknow.js" in result.stdout) == patch, result.stdout
    assert f"v{version}" in git("tag", cwd=origin).split(), version
    if fail_first:
        (work / "Cargo.toml").write_text(f'[workspace.package]\nversion = "{before}"\n')
        git("commit", "-qam", "after", cwd=work)
        after = git("rev-parse", "HEAD", cwd=work).strip()
        refused = subprocess.run(["sh", "deploy/release.sh", version, str(notes)], cwd=work, env=env, capture_output=True, text=True, timeout=60)
        assert refused.returncode != 0, (version, refused.stdout, refused.stderr)
        assert git("status", "--porcelain", cwd=work) == "", git("status", "--porcelain", cwd=work)
        assert git("rev-parse", "HEAD", cwd=work).strip() == after
        assert git("rev-parse", "main", cwd=origin).strip() == tagged
    print(f"ok - release {version} from {before}{' (run again)' if fail_first else ''}: pins at {pinned}")


with tempfile.TemporaryDirectory(prefix="lmk-release-test-") as directory:
    tmp = pathlib.Path(directory)
    mock_dir = tmp / "bin"
    mock_dir.mkdir()
    for name in ["gh", "npm", "cargo", "sleep"]:
        path = mock_dir / name
        path.write_text(f"#!{sys.executable}\n" + RELEASE_MOCK)
        path.chmod(0o755)
    release(tmp, "0.16.1", "0.17.0", mock_dir)
    release(tmp, "0.16.1", "0.16.2", mock_dir)
    release(tmp, "0.17.0", "0.17.0", mock_dir)
    release(tmp, "0.16.1", "0.17.0", mock_dir, fail_first="npm")
    release(tmp, "0.16.1", "0.16.2", mock_dir, fail_first="npm")
    release(tmp, "0.16.1", "0.16.2", mock_dir, fail_first="run")
