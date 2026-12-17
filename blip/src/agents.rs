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
use ring::digest::{SHA256, digest};
use ring::rand::{SecureRandom, SystemRandom};
use serde::Deserialize;
use serde_json::{Value, json};
use tenon_client::proxy::{Tls, forward};
use tenon_client::{Api, Client, Key, Object};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::sync::watch;
use tokio::time::{Instant, sleep, timeout};

use crate::{
    API_VERSION,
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

fn api(client: &Client, resource: &str) -> Api<Object> {
    Api::new(client, API_VERSION, resource)
}

fn key(name: &str) -> Key {
    ("default".into(), name.into())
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
        while live() && !host::displaced() {
            let start = Instant::now();
            let Err(e) = agent.run(&mut status).await else {
                break;
            };
            eprintln!("agent {vm}: {e}");
            if let Some(failure) = e.downcast_ref::<acp::Failure>() {
                while live() && !host::displaced() {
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
        let (vm, uid, live) = (self.vm, self.uid, self.live);
        if !live() || host::displaced() {
            return Err("inactive".into());
        }
        input["runner"] = json!(uid);
        let (v, binding) =
            claim::active_claim(self.client, &self.relay.host.uid, vm, &self.guest.claim).await?;
        let c = &binding.claim;
        let session = self.relay.local.session();
        let status = v.rest.get("status").ok_or("missing VM status")?;
        if session.is_null()
            || v.metadata.uid != uid
            || !v.metadata.deletion_timestamp.is_empty()
            || status["session"] != session
            || status["phase"] != "Running"
            || c["metadata"]["annotations"]["compute.tenon.io/claim-vm-uid"] != uid
            || c["metadata"]["annotations"]["compute.tenon.io/claim-vm"] != vm
            || c["metadata"]["annotations"]["compute.tenon.io/claim-interface-uid"]
                != self.guest.iface.metadata.uid
            || c["status"]["node"] != self.relay.host.name
            || c["status"]["address"] != self.guest.iface.spec.ip
            || v.metadata
                .annotations
                .get("compute.tenon.io/claim-uid")
                .map(String::as_str)
                != c["metadata"]["uid"].as_str()
            || !live()
            || host::displaced()
        {
            return Err("stale VM".into());
        }
        let mut body = json!({"attempt":binding.attempt});
        body["input"] = input;
        let req = Request::post(binding.path).body(body.to_string().into())?;
        let res = forward(&self.relay.tls, self.relay.addr, req).await?;
        let status = res.status();
        let bytes = Limited::new(res.into_body(), LIMIT)
            .collect()
            .await?
            .to_bytes();
        if !live() || host::displaced() || self.relay.local.session() != session {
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
