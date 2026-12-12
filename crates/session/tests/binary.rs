use std::io::BufRead;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use lmk_proto::directory::Directory;

fn letmeknow(home: &Path, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_letmeknow"))
        .arg("--home")
        .arg(home)
        .args(args)
        .env_remove("LETMEKNOW_SESSION")
        .output()
        .unwrap()
}

/// A home in `dir` holding a cached directory of `localhost:1`, where nothing listens.
fn seeded_home(dir: &Path) -> PathBuf {
    let home = dir.join("home");
    std::fs::create_dir_all(home.join("directories")).unwrap();
    std::fs::write(home.join("directories/localhost_1.json"), serde_json::to_vec(&Directory::builtin()).unwrap()).unwrap();
    home
}

#[test]
fn binary_cli_errors_format_guards_and_device_reuse() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");

    assert!(String::from_utf8(letmeknow(&home, &["skill"]).stdout).unwrap().starts_with("---\nname: letmeknow"));
    let groups = letmeknow(&home, &["groups"]);
    assert!(!groups.status.success() && String::from_utf8(groups.stderr).unwrap().contains("no session is running"));
    let send = letmeknow(&home, &["--session", "0123abcd", "send", "hi"]);
    assert!(String::from_utf8(send.stderr).unwrap().contains("no session of this machine has a fingerprint that begins 0123abcd"));
    assert!(!letmeknow(&home, &["invite", "--no-such-flag"]).status.success());

    // Earlier formats (v4 and v16) are refused without touching state.
    for (label, fmt) in [("v4", "4\n"), ("v16", "16\n"), ("v17", "17\n")] {
        let old = dir.path().join(label);
        let sess = old.join("sessions/abcd1234abcd1234");
        if label == "v16" {
            std::fs::create_dir_all(&sess).unwrap();
            std::fs::write(sess.join("session.db"), b"v16-sentinel").unwrap();
        } else {
            std::fs::create_dir_all(&old).unwrap();
        }
        std::fs::write(old.join("format"), fmt).unwrap();
        let out = letmeknow(&old, &["listen"]);
        assert!(!out.status.success() && String::from_utf8(out.stderr).unwrap().contains("earlier letmeknow"));
        assert_eq!(std::fs::read_to_string(old.join("format")).unwrap(), fmt);
        if label == "v16" {
            assert_eq!(std::fs::read(sess.join("session.db")).unwrap(), b"v16-sentinel");
        } else {
            assert!(!old.join("sessions").exists());
        }
    }

    // Explicit current home reuses its device key.
    let cur = dir.path().join("v18");
    std::fs::create_dir_all(&cur).unwrap();
    std::fs::write(cur.join("format"), "18\n").unwrap();
    let first = letmeknow(&cur, &["device"]);
    let again = letmeknow(&cur, &["device"]);
    assert!(first.status.success() && again.status.success() && first.stdout == again.stdout);

    // Linux default XDG dir with earlier format refuses session commands but still runs `skill` and `serve --initialize`.
    #[cfg(target_os = "linux")]
    {
        let xdg = dir.path().join("xdg");
        let old_default = xdg.join("letmeknow");
        std::fs::create_dir_all(&old_default).unwrap();
        std::fs::write(old_default.join("format"), "4\n").unwrap();
        std::fs::write(old_default.join("device.json"), r#"{"name":"old"}"#).unwrap();
        let run_xdg = |args: &[&str]| {
            Command::new(env!("CARGO_BIN_EXE_letmeknow"))
                .args(args)
                .env("XDG_DATA_HOME", &xdg)
                .env_remove("LETMEKNOW_HOME")
                .env_remove("LETMEKNOW_SESSION")
                .output()
                .unwrap()
        };
        for cmd in ["device", "listen", "sessions"] {
            let out = run_xdg(&[cmd]);
            assert!(!out.status.success() && String::from_utf8(out.stderr).unwrap().contains("earlier letmeknow"));
        }
        assert!(String::from_utf8(run_xdg(&["skill"]).stdout).unwrap().starts_with("---\nname: letmeknow"));
        let state = xdg.join("state");
        let serve = run_xdg(&["serve", "--initialize", "--domain", "relay.example", "--state", state.to_str().unwrap()]);
        assert!(serve.status.success() && String::from_utf8(serve.stdout).unwrap().starts_with("membership: relay.example\nkey: "));
        assert_eq!(std::fs::read_to_string(old_default.join("device.json")).unwrap(), r#"{"name":"old"}"#);
        assert!(!xdg.join("letmeknow-v18").exists());
    }
}

#[test]
fn binary_listen_logging_termux_and_detached_attach() {
    let read_ready = |child: &mut std::process::Child| -> String {
        let mut line = String::new();
        std::io::BufReader::new(child.stdout.take().unwrap()).read_line(&mut line).unwrap();
        line
    };
    for (rust_log, quiet, termux) in [(None, true, Some("/data/data/com.termux/files/home/letmeknow")), (Some("debug"), false, None)] {
        let dir = tempfile::tempdir().unwrap();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_letmeknow"));
        cmd.arg("--home").arg(seeded_home(dir.path())).args(["listen", "--membership", "localhost:1"]).env_remove("LETMEKNOW_SESSION").env_remove("RUST_LOG");
        if let Some(level) = rust_log { cmd.env("RUST_LOG", level); }
        if let Some(exe) = termux { cmd.env("TERMUX_EXEC__PROC_SELF_EXE", exe); }
        let mut child = cmd.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        let ready = read_ready(&mut child);
        assert!(ready.contains(r#""type":"ready""#), "{ready}");
        if let Some(exe) = termux { assert!(ready.contains(&format!(r#""bin":"{exe}""#)), "{ready}"); }
        child.kill().unwrap();
        let stderr = String::from_utf8(child.wait_with_output().unwrap().stderr).unwrap();
        assert!(stderr.is_empty() == quiet && !stderr.contains('\x1b'), "{stderr}");
    }

    let dir = tempfile::tempdir().unwrap();
    let home = seeded_home(dir.path());
    let spawn = |args: &[&str]| Command::new(env!("CARGO_BIN_EXE_letmeknow")).arg("--home").arg(&home).args(args).env_remove("LETMEKNOW_SESSION").stdout(Stdio::piped()).stderr(Stdio::null()).spawn().unwrap();
    let mut listen = spawn(&["listen", "--detached", "--membership", "localhost:1"]);
    let fp = serde_json::from_str::<serde_json::Value>(&read_ready(&mut listen)).unwrap()["fp"].as_str().unwrap().to_owned();
    let mut reader = spawn(&["--session", &fp, "attach"]);
    assert_eq!(serde_json::from_str::<serde_json::Value>(&read_ready(&mut reader)).unwrap()["fp"], fp.as_str());
    assert!(String::from_utf8(letmeknow(&home, &["--session", &fp, "attach"]).stderr).unwrap().contains("has a reader attached already"));
    for child in [&mut reader, &mut listen] { child.kill().unwrap(); child.wait().unwrap(); }
}

#[cfg(unix)]
#[test]
fn command_channel_recovers_after_fd_exhaustion() {
    use std::io::{Read, Write};
    let dir = tempfile::tempdir().unwrap();
    let home = seeded_home(dir.path());
    let mut listen = Command::new("sh")
        .args(["-c", "ulimit -n 128 && exec \"$1\" --home \"$2\" listen --device --membership localhost:1", "sh", env!("CARGO_BIN_EXE_letmeknow"), home.to_str().unwrap()])
        .env_remove("LETMEKNOW_SESSION").stdout(Stdio::piped()).stderr(Stdio::null())
        .spawn().unwrap();
    let mut ready = String::new();
    std::io::BufReader::new(listen.stdout.take().unwrap()).read_line(&mut ready).unwrap();
    let fp = serde_json::from_str::<serde_json::Value>(&ready).unwrap()["fp"].as_str().unwrap().to_owned();
    let port = serde_json::from_slice::<serde_json::Value>(&std::fs::read(home.join("sessions").join(&fp).join("endpoint")).unwrap()).unwrap()["port"].as_u64().unwrap() as u16;
    let mut held = Vec::new();
    for _ in 0..160 {
        let Ok(s) = std::net::TcpStream::connect(("127.0.0.1", port)) else { break };
        held.push(s);
    }
    if let Ok(mut probe) = std::net::TcpStream::connect(("127.0.0.1", port)) {
        probe.set_read_timeout(Some(std::time::Duration::from_millis(300))).unwrap();
        let _ = probe.write_all(b"{}\n");
        let _ = probe.read(&mut [0; 1]);
    }
    drop(held);
    let groups = letmeknow(&home, &["--session", &fp, "groups"]);
    listen.kill().unwrap();
    listen.wait().unwrap();
    assert!(groups.status.success(), "{}", String::from_utf8_lossy(&groups.stderr));
}

#[test]
fn terminal_election_persistent_device_and_expiry() {
    use serde_json::Value;
    let dir = tempfile::tempdir().unwrap();
    let home = seeded_home(dir.path());
    let open = |args: &[&str]| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_letmeknow"))
            .arg("--home").arg(&home).args(args).args(["listen", "--membership", "localhost:1"])
            .env_remove("LETMEKNOW_SESSION").stdout(Stdio::piped()).spawn().unwrap();
        let mut line = String::new();
        std::io::BufReader::new(child.stdout.take().unwrap()).read_line(&mut line).unwrap();
        (child, serde_json::from_str::<Value>(&line).unwrap())
    };
    let (mut a, first) = open(&[]);
    let device: Value = serde_json::from_slice(&letmeknow(&home, &["device"]).stdout).unwrap();
    assert_eq!(first["device"], device["fp"]);
    let other = letmeknow(&home, &["--proxy", "socks5h://localhost:9000", "listen", "--membership", "localhost:1"]);
    assert!(!other.status.success() && String::from_utf8_lossy(&other.stderr).contains("different proxy"));
    let parked: Value = serde_json::from_slice(&letmeknow(&home, &["reserve"]).stdout).unwrap();
    let address = parked["fp"].as_str().unwrap();
    let (mut b, second) = open(&["--session", address]);
    assert_eq!(second["device"], first["device"]);
    assert_ne!(second["fp"], first["fp"]);
    assert_eq!(second["log"], first["log"]);
    assert!(!letmeknow(&home, &["--session", address, "listen", "--membership", "localhost:1"]).status.success());
    a.kill().unwrap();
    a.wait().unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !letmeknow(&home, &["--session", address, "groups"]).status.success() {
        assert!(std::time::Instant::now() < deadline && b.try_wait().unwrap().is_none());
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let expired = first["fp"].as_str().unwrap();
    assert!(!letmeknow(&home, &["--session", expired, "groups"]).status.success());
    assert!(!letmeknow(&home, &["--session", expired, "listen", "--membership", "localhost:1"]).status.success());
    b.kill().unwrap();
    b.wait().unwrap();
    let (mut resumed, third) = open(&["--session", address]);
    assert_eq!(third["fp"], second["fp"]);
    resumed.kill().unwrap();
    resumed.wait().unwrap();
}
