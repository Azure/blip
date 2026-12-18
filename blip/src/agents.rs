//! Host-side ACP relay. The guest never has credentials for the control
//! plane or transcript stream.
mod acp;
mod claim;
mod mcp;

use std::error::Error;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use http_body_util::{BodyExt, Limited};
use hyper::Request;
use ring::rand::{SecureRandom, SystemRandom};
use serde::Deserialize;
use serde_json::{Value, json};
use tenon_client::Client;
use tenon_client::proxy::{Tls, forward};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::sync::watch;
use tokio::time::{Instant, sleep, timeout};

use crate::{
    fabric::{Grants, Host},
    guest::Live,
    host,
};

const LIMIT: usize = 512 * 1024;
const WAIT: Duration = Duration::from_secs(12);

type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    scheduler: SocketAddr,
    tls: Tls,
    transcript_bytes: Option<u64>,
}

pub struct Relay {
    addr: SocketAddr,
    tls: tokio_rustls::TlsConnector,
    host: Host,
    local: host::Local,
    grants: Grants,
    limit: u64,
}

fn token() -> String {
    let mut buf = [0; 24];
    SystemRandom::new()
        .fill(&mut buf)
        .expect("system randomness");
    crate::hex(&buf)
}

impl Config {
    pub fn host(self, host: Host, local: host::Local, grants: Grants) -> Result<Relay> {
        let limit = self.transcript_bytes.unwrap_or(1 << 30);
        if !(1..=1 << 30).contains(&limit) {
            return Err("invalid transcript_bytes".into());
        }
        Ok(Relay {
            addr: self.scheduler,
            tls: self.tls.client()?,
            host,
            local,
            grants,
            limit,
        })
    }
}

pub struct Guest {
    pub claim: String,
    pub path: std::path::PathBuf,
    pub workspace: bool,
    pub init: bool,
    pub iface: Arc<crate::iface::Iface>,
}

struct Agent<'a> {
    relay: &'a Relay,
    client: &'a Client,
    vm: &'a str,
    uid: &'a str,
    live: &'a Live,
    guest: Guest,
}

impl Relay {
    pub async fn run(
        &self,
        client: &Client,
        guest: Guest,
        name: &str,
        uid: &str,
        live: &Live,
        mut status: watch::Receiver<crate::guest::Status>,
    ) {
        let Some(vm) = name.strip_prefix("default/virtualmachines/") else {
            return std::future::pending().await;
        };
        let agent = Agent {
            relay: self,
            client,
            vm,
            uid,
            live,
            guest,
        };
        let mut retry = Duration::from_millis(25);
        while live.active() {
            let start = Instant::now();
            let Err(e) = agent.run(&mut status).await else {
                break;
            };
            eprintln!("agent {vm}: {e}");
            if let Some(failure) = e.downcast_ref::<acp::Failure>() {
                while live.active() {
                    if agent
                        .call(json!({"op":"fail","reason":failure.reason()}))
                        .await
                        .is_ok()
                    {
                        break;
                    }
                    sleep(Duration::from_millis(250)).await;
                }
                break;
            }
            // Recover promptly from an isolated disconnect, but don't spin on
            // a listener that repeatedly accepts and drops the connection.
            if start.elapsed() >= Duration::from_secs(1) {
                retry = Duration::from_millis(25);
            }
            sleep(retry).await;
            retry = (retry * 2).min(Duration::from_millis(200));
        }
        // Token service lifetime is independent from ACP shutdown.
        std::future::pending().await
    }
}

impl Agent<'_> {
    async fn call(&self, input: Value) -> Result<Value> {
        let out = timeout(WAIT, self.exchange(input)).await??;
        if out["error"].is_string() {
            return Err(format!("control: {}", out["error"]).into());
        }
        Ok(out)
    }

    async fn exchange(&self, mut input: Value) -> Result<Value> {
        let binding = self.authenticate().await?;
        input["runner"] = json!(self.uid);
        let mut body = json!({"attempt":binding.attempt});
        body["input"] = input;
        let req = Request::post(binding.path).body(body.to_string().into())?;
        let res = forward(&self.relay.tls, self.relay.addr, req).await?;
        let status = res.status();
        let bytes = Limited::new(res.into_body(), LIMIT)
            .collect()
            .await?
            .to_bytes();
        if !self.live.active() || self.relay.local.session() != binding.session {
            return Err("displaced".into());
        }
        let out = if status.is_success() {
            serde_json::from_slice(&bytes)?
        } else {
            json!({"error":String::from_utf8_lossy(&bytes),"status":status.as_u16()})
        };
        Ok(out)
    }
}
