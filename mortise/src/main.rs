#![forbid(unsafe_code)]
//! Mortise: a controller manager whose control loops are Controller objects, Lua scripts that
//! watch, reconcile and write Tenon objects. Processes split the 64 shards of `tenon.io/shard`
//! among themselves, and run every Controller over the objects of the shards they hold.

mod aggregate;
mod fleet;
mod http;
mod lua;
mod run;
mod scoped;
mod spec;
mod steer;
mod stream;

#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
#[path = "../tests/unit/peer.rs"]
mod peer;

/// glibc's malloc gives each of the many threads (up to eight per Controller) an arena that keeps
/// what it once held; jemalloc's background threads return what is freed.
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use std::error::Error;
use std::sync::Arc;
use std::time::Duration;
use tenon_client::{Client, Config, Election, Object as Obj};
use tokio::signal::unix::{SignalKind, signal};

const API_VERSION: &str = "mortise.tenon.io/v1alpha1";

const USAGE: &str = "usage:
  mortise --guest [--config /etc/mortise/tenon.toml]
  mortise --name NAME [--config /etc/mortise/tenon.toml] [--heartbeat 10s] [--writes 32]
    [--reconciles 1024] [--script-memory 256] [--script-timeout 1s] [--extensions FILE]";

#[tokio::main]
async fn main() {
    if let Err(e) = run(std::env::args().skip(1).collect()).await {
        eprintln!("mortise: {e}");
        std::process::exit(2);
    }
}

async fn run(args: Vec<String>) -> Result<(), Box<dyn Error>> {
    let mut config = "/etc/mortise/tenon.toml".to_string();
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if args.iter().any(|a| a == "--guest") {
        let path = match args.as_slice() {
            [_] => &config,
            [g, c, path] if g == "--guest" && c == "--config" => path,
            [c, path, g] if g == "--guest" && c == "--config" => path,
            _ => return Err(USAGE.into()),
        };
        return run::guest::run(Config::load(path)?).await;
    }
    tenon_client::metrics::enable();
    tenon_client::metrics::serve(fleet::metrics)?;
    let mut name = String::new();
    let mut extensions = None;
    let (mut heartbeat, mut writes, mut reconciles) = (10, 32, 1024);
    let (mut memory, mut timeout) = (256, 1);
    let mut args = args.into_iter();
    while let Some(f) = args.next() {
        let Some(v) = args.next() else {
            return Err(format!("{f}: missing value\n{USAGE}").into());
        };
        let num = |v: &str| {
            let n = v.strip_suffix('s').unwrap_or(v).parse::<u64>();
            n.map_err(|e| format!("{f}: invalid value {v:?}: {e}"))
        };
        match f.as_str() {
            "--config" => config = v,
            "--name" => name = v,
            "--extensions" => extensions = Some(http::Server::load(&v)?),
            // renewTime has whole seconds: a shorter heartbeat could renew without a change.
            "--heartbeat" => heartbeat = num(&v)?.max(2),
            "--writes" => writes = num(&v)?.max(1),
            "--reconciles" => reconciles = num(&v)?.max(1),
            "--script-memory" => memory = num(&v)?.max(1),
            "--script-timeout" => timeout = num(&v)?.max(1),
            _ => return Err(format!("unknown flag {f} {v}\n{USAGE}").into()),
        }
    }
    let label = name.len() <= 63
        && name.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
        && name.ends_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
        && (name.bytes()).all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if !label {
        return Err(format!("--name must be a DNS label, unique to this process\n{USAGE}").into());
    }
    // Never load Controller scripts from a credential's implicit tenant scope.
    let client = Client::new(&Config::load(&config)?)?.platform();
    let mut term = signal(SignalKind::terminate())?;
    let observer = client.clone();
    let election = Election::with_options(
        &client,
        "mortise",
        &name,
        tenon_client::ElectionOptions {
            heartbeat: Duration::from_secs(heartbeat),
            writes: writes as usize,
            member_state: Some(Box::new(move || {
                fleet::member_state(reconciles, observer.retry_stats())
            })),
            ..Default::default()
        },
    )?;
    let opts = Arc::new(run::Opts {
        name: name.clone(),
        extensions,
        membership: election.membership(),
        reconciles: reconciles as usize,
        memory: (memory as usize) << 20,
        timeout: Duration::from_secs(timeout),
    });
    eprintln!("mortise: {name}: running");
    let (stop, shutdown) = tokio::sync::oneshot::channel();
    let mut controllers = tokio::spawn(run::run(client, opts, shutdown));
    tokio::select! {
        _ = term.recv() => {}
        _ = tokio::signal::ctrl_c() => {}
    }
    eprintln!("mortise: {name}: releasing shards");
    let _ = stop.send(());
    if tokio::time::timeout(Duration::from_secs(5), &mut controllers)
        .await
        .is_err()
    {
        controllers.abort();
    }
    election.shutdown().await;
    Ok(())
}
