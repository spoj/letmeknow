use letmeknow::cli::{Cli, Command, call, home_dir, running_session, session_dir, session_named};
use letmeknow::session::Config;
use letmeknow::{Network, routing};
use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    use std::io::IsTerminal;
    use tracing_subscriber::EnvFilter;
    // Dependencies' logs, such as openmls's errors on messages of a past epoch, do not concern the agent.
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("off,letmeknow=warn,lmk=warn"));
    tracing_subscriber::fmt().with_env_filter(filter).with_ansi(std::io::stderr().is_terminal()).with_writer(std::io::stderr).init();
    let cli = letmeknow::cli::parse(std::env::args_os()).unwrap_or_else(|error| error.exit());
    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            if std::env::var("LETMEKNOW_JSON_ERRORS").as_deref() == Ok("1") {
                eprintln!("{}", letmeknow::cli::error_response(&error));
            } else {
                eprintln!("letmeknow: {error:#}");
            }
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> anyhow::Result<()> {
    match cli.command {
        Command::Skill => {
            print!("{}", letmeknow::SKILL);
            return Ok(());
        }
        Command::Serve(serve) => return letmeknow::serve(*serve).await,
        _ => {}
    }
    let home = home_dir(cli.home)?;
    match cli.command {
        Command::Listen { membership, detached, allow_private, device, keep } => {
            let egress = if allow_private {
                lmk_carrier::EgressPolicy::AllowPrivate
            } else {
                lmk_carrier::EgressPolicy::from_env()
            };
            use sha2::{Digest, Sha256};
            let proxy = lmk_carrier::resolve_proxy_from_env(cli.proxy.as_deref())?;
            let network = Network::with_roots(&home, letmeknow::roots()?, egress, proxy.as_ref())?;
            // Compare actual transport settings over authenticated local IPC. Never log
            // the URL (it can contain credentials) or persist this fingerprint.
            let mut hash = Sha256::new();
            hash.update(format!("{egress:?}\0"));
            if let Some(proxy) = proxy { hash.update(proxy.as_str()); }
            hash.update([0]);
            if let Some(file) = std::env::var_os("LETMEKNOW_CA") {
                hash.update(std::fs::read(file)?);
            }
            let transport = hex::encode(hash.finalize());
            let fp = lmk_node::fp(&letmeknow::device(&home)?.0);
            let dir = session_dir(&home, &fp)?;
            let selected = cli.session.map(|name| session_named(&home, name)).transpose()?;
            let resume = match selected.as_deref() {
                Some(name) => {
                    let (member, route) = routing::split(name)?;
                    anyhow::ensure!(member == fp && (route.is_empty() || !(detached || device)), "expected this home's bare device");
                    Some(route)
                }
                None if detached || device => Some(""),
                None => None,
            };
            anyhow::ensure!(!(resume == Some("") && keep), "the device is always persistent");
            let _primary = if resume == Some("") {
                let primary = dir.join("primary");
                letmeknow::cli::private_dir(&primary)?;
                Some(letmeknow::lock::SessionLock::try_acquire(&primary)?)
            } else { None };
            let config = Config { dir, membership, transport, detached: true };
            let print = |line: String| {
                use std::io::Write;
                writeln!(std::io::stdout(), "{line}")
            };
            // Work in flight runs on the loop's thread, a step at a time.
            tokio::task::LocalSet::new().run_until(async {
                if detached {
                    letmeknow::listen(config, &home, network, print, letmeknow::shutdown()).await
                } else {
                    routing::listen(&home, config, network, resume, keep, print).await
                }
            }).await
        }
        Command::Attach => {
            let session = match cli.session {
                Some(session) => session_named(&home, session)?,
                None => running_session(&home).await?,
            };
            let print = |line: String| {
                use std::io::Write;
                writeln!(std::io::stdout(), "{line}")
            };
            letmeknow::cli::attach(&home, &session, print).await
        }
        Command::Sessions => {
            println!("{}", letmeknow::sessions(&home).await?);
            Ok(())
        }
        Command::Reserve => {
            let fp = lmk_node::fp(&letmeknow::device(&home)?.0);
            let route = routing::reserve(&session_dir(&home, &fp)?)?;
            println!("{}", serde_json::json!({"fp": routing::address(&fp, &route), "device": fp}));
            Ok(())
        }
        Command::Retire { address } => {
            let target = match address.or(cli.session) {
                Some(session) => session_named(&home, session)?,
                None => anyhow::bail!("pass a terminal address (`device/route`) or --session"),
            };
            let (device, route) = routing::split(&target)?;
            anyhow::ensure!(!route.is_empty(), "cannot retire the bare device {device}; pass a terminal address (`device/route`)");
            let dir = session_dir(&home, device)?;
            let outcome = routing::retire(&dir, route)?;
            if let Ok(channel) = letmeknow::cli::connect(&dir.join("endpoint")).await {
                let _ = letmeknow::cli::retire_on_driver(channel, route).await;
            }
            println!("{}", serde_json::json!({ "fp": target, "retired": outcome.retired, "active": outcome.active }));
            Ok(())
        }
        Command::Device => {
            let key = letmeknow::device(&home)?.0;
            println!("{}", serde_json::json!({ "fp": lmk_node::fp(&key), "key": hex::encode(key) }));
            Ok(())
        }
        Command::Skill | Command::Serve(_) => unreachable!(),
        Command::Request(request) => {
            let session = match cli.session {
                Some(session) => session_named(&home, session)?,
                None => running_session(&home).await?,
            };
            let answer = call(&home, &session, request).await?;
            println!("{}", letmeknow::short::line(&answer));
            Ok(())
        }
    }
}
