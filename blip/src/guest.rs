//! Per-VM vsock sockets share one lifetime, guarded by the running VM identity.
use futures_util::{StreamExt, stream::FuturesUnordered};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use std::{fs, io};
use tenon_client::{Client, Method};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, copy_bidirectional};
use tokio::net::{TcpStream, UnixListener, UnixStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};

const SOCKET: &str = "vsock.sock_29796";
const TOKEN: &str = "vsock.sock_29797";
const TENON: &str = "vsock.sock_29798";
const CONNECTIONS: usize = 8;

pub type Live = Arc<dyn Fn() -> bool + Send + Sync>;

pub enum Service {
    /// A pool VM awaiting handoff gets only the workload token socket.
    Parked,
    Workload,
    Agent(crate::agents::Guest),
    Mortise,
}

pub struct Proxy {
    client: Client,
    relay: Option<Arc<crate::agents::Relay>>,
    servers: Arc<[String]>,
    serving: Mutex<HashMap<String, Serving>>,
}

struct Serving {
    dir: PathBuf,
    isolated: bool,
    live: Live,
    guest: Option<watch::Receiver<Status>>,
    task: JoinHandle<()>,
}

impl Drop for Serving {
    fn drop(&mut self) {
        self.task.abort();
        let _ = fs::remove_file(self.dir.join(TOKEN));
        if self.isolated {
            let _ = fs::remove_file(self.dir.join(TENON));
        }
        if self.guest.is_some() {
            let _ = fs::remove_file(self.dir.join(SOCKET));
        }
    }
}

impl Proxy {
    pub fn new(client: Client, relay: Option<crate::agents::Relay>, servers: Vec<String>) -> Self {
        Self {
            client,
            relay: relay.map(Arc::new),
            servers: servers.into(),
            serving: Mutex::default(),
        }
    }

    pub fn serve(
        &self,
        uid: &str,
        dir: &Path,
        name: String,
        live: Live,
        service: Service,
        bootstrap: impl FnOnce() -> Bootstrap,
    ) -> Result<(), String> {
        let mut serving = self.serving.lock().unwrap();
        let isolated = matches!(service, Service::Mortise);
        let needs_setup = matches!(service, Service::Workload | Service::Agent(_));
        if let Some(s) = serving.get(uid)
            && s.dir == dir
            && s.isolated == isolated
            && s.guest.is_some() == needs_setup
            && (s.live)()
            && !s.task.is_finished()
            && dir.join(TOKEN).exists()
            && (!isolated || dir.join(TENON).exists())
            && (!needs_setup || dir.join(SOCKET).exists())
        {
            return Ok(());
        }
        serving.remove(uid);
        let bind = |p: &Path| {
            let e = |e: std::io::Error| format!("{}: {e}", p.display());
            let _ = fs::remove_file(p);
            let listener = UnixListener::bind(p).map_err(e)?;
            fs::set_permissions(p, fs::Permissions::from_mode(0o600)).map_err(e)?;
            Ok::<_, String>(listener)
        };
        let listener = bind(&dir.join(TOKEN))?;
        let api = isolated.then(|| bind(&dir.join(TENON))).transpose()?;
        let (tx, mut rx) = watch::channel(Status::default());
        let bootstrap = needs_setup
            .then(|| bind(&dir.join(SOCKET)))
            .transpose()?
            .map(|socket| (bootstrap(), socket));
        let guest = needs_setup.then(|| rx.clone());
        let init = bootstrap
            .as_ref()
            .is_some_and(|(boot, _)| boot.command.is_some());
        // Keep the socket owner out of its tasks so dropping it aborts them all.
        let (id, current) = (uid.to_string(), live.clone());
        let (client, relay, servers) = (
            self.client.clone(),
            self.relay.clone(),
            self.servers.clone(),
        );
        let task = tokio::spawn(async move {
            let tokens = Self::tokens(&client, listener, &name, &id, &current, isolated);
            let setup = async {
                if let Some((boot, socket)) = bootstrap {
                    boot.run(socket, &current, tx).await;
                } else {
                    std::future::pending().await
                }
            };
            let route = async {
                if let Some(api) = api {
                    forward(api, &servers, &current).await;
                } else if let (Service::Agent(guest), Some(relay)) = (service, relay) {
                    // Setup may install the ACP server itself.
                    if init && rx.wait_for(|s| s.exit == Some(0)).await.is_err() {
                        return;
                    }
                    relay.run(&client, guest, &name, &id, &current, rx).await;
                } else {
                    std::future::pending().await
                }
            };
            tokio::select! {
                _ = tokens => (),
                _ = setup => (),
                _ = route => (),
            }
        });
        serving.insert(
            uid.into(),
            Serving {
                dir: dir.into(),
                isolated,
                live,
                guest,
                task,
            },
        );
        Ok(())
    }

    pub fn stop(&self, uid: &str) {
        self.serving.lock().unwrap().remove(uid);
    }

    pub fn guest(&self, uid: &str) -> Status {
        let serving = self.serving.lock().unwrap();
        serving
            .get(uid)
            .and_then(|s| s.guest.as_ref())
            .map(|rx| *rx.borrow())
            .unwrap_or_default()
    }

    async fn tokens(
        client: &Client,
        listener: UnixListener,
        name: &str,
        uid: &str,
        live: &Live,
        isolated: bool,
    ) {
        let path = format!("/apis/compute.tenon.io/v1alpha1/namespaces/{name}/token");
        loop {
            if let Ok((mut conn, _)) = listener.accept().await {
                let work = Self::answer(client, &mut conn, &path, uid, live, isolated);
                let _ = timeout(Duration::from_secs(5), work).await;
            }
            // Bound issuance and concurrent requests per workload.
            sleep(Duration::from_secs(1)).await;
        }
    }

    async fn answer(
        client: &Client,
        conn: &mut UnixStream,
        path: &str,
        uid: &str,
        live: &Live,
        isolated: bool,
    ) -> std::io::Result<()> {
        let mut line = String::new();
        BufReader::new((&mut *conn).take(4096))
            .read_line(&mut line)
            .await?;
        let req: Value = serde_json::from_str(&line)?;
        let live = || !crate::host::displaced() && live();
        let reply = if !live() || !line.ends_with('\n') {
            json!({"error":"workload is not running"})
        } else if let Some(body) = token_request(uid, &req, isolated) {
            match client
                .call::<Value>(
                    Method::POST,
                    path,
                    "application/json",
                    body.to_string().into(),
                )
                .await
            {
                Ok(v) if live() => v,
                _ => json!({"error":"token request denied or unavailable"}),
            }
        } else {
            json!({"error":"token audience denied"})
        };
        conn.write_all(format!("{reply}\n").as_bytes()).await?;
        conn.shutdown().await
    }
}

fn token_request(uid: &str, req: &Value, isolated: bool) -> Option<Value> {
    let audience = req["audience"].as_str()?;
    let mortise = matches!(audience, "mortise-runtime" | "mortise-script");
    (isolated == mortise).then(|| json!({"uid":uid,"audience":audience}))
}

// The guest negotiates TLS directly with Tenon. No HTTP parsing, destination
// preamble or host credentials. Dropping this future closes even idle streams.
async fn forward(listener: UnixListener, servers: &[String], live: &Live) {
    let mut streams = FuturesUnordered::new();
    while !crate::host::displaced() && live() {
        tokio::select! {
            _ = sleep(Duration::from_millis(250)) => (),
            _ = streams.next(), if !streams.is_empty() => (),
            accepted = listener.accept() => {
                let Ok((guest, _)) = accepted else { return };
                if streams.len() < CONNECTIONS {
                    streams.push(tunnel(guest, servers));
                }
            }
        }
    }
}

async fn tunnel(mut guest: UnixStream, servers: &[String]) {
    for addr in servers {
        if let Ok(Ok(mut api)) = timeout(Duration::from_secs(3), TcpStream::connect(addr)).await {
            let _ = copy_bidirectional(&mut guest, &mut api).await;
            return;
        }
    }
}

// The guest connects after switching to its real root. It can replay the setup
// result to a replacement Blip without running the command a second time.
pub struct Bootstrap {
    pub command: Option<String>,
    pub network: bool,
    pub wake: Box<dyn Fn() + Send + Sync>,
}

#[derive(Clone, Copy, Default, PartialEq)]
pub struct Status {
    pub userspace: bool,
    pub exit: Option<u8>,
}

impl Bootstrap {
    async fn run(self, listener: UnixListener, live: &Live, status: watch::Sender<Status>) {
        while let Ok((conn, _)) = listener.accept().await {
            let _ = self.handle(conn, live, &status).await;
            // A guest can reboot without changing the VMM's identity.
            if status.send_replace(Status::default()).userspace {
                (self.wake)();
            }
            // Bound reconnects even if a guest keeps sending invalid greetings.
            sleep(Duration::from_millis(100)).await;
        }
    }

    async fn handle(
        &self,
        mut conn: UnixStream,
        live: &Live,
        status: &watch::Sender<Status>,
    ) -> io::Result<()> {
        let active = || !crate::host::displaced() && live();
        let publish = |exit| {
            status.send_replace(Status {
                userspace: true,
                exit,
            });
            (self.wake)();
        };
        let mut hello = [0; 7];
        timeout(Duration::from_secs(5), conn.read_exact(&mut hello)).await??;
        if &hello != b"BLIP/1\n" || !active() {
            return Ok(());
        }
        publish(None);
        let request = json!({"init": self.command, "network": self.network});
        conn.write_all(format!("{request}\n").as_bytes()).await?;
        if self.command.is_some() {
            // Setup can take minutes. Only a decimal shell exit code crosses
            // back to the host, never stdout, stderr or guest-supplied status.
            let mut line = String::new();
            BufReader::new((&mut conn).take(4))
                .read_line(&mut line)
                .await?;
            let code = line.strip_suffix('\n').and_then(|s| s.parse::<u8>().ok());
            if code.is_none() || !active() {
                return Ok(());
            }
            publish(code);
        }
        let _ = conn.read_u8().await;
        Ok(())
    }
}

#[cfg(test)]
#[path = "../tests/unit/guest.rs"]
mod tests;
