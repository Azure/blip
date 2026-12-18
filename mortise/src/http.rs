//! Two mutually authenticated HTTP listeners.
//! Lua owns routing and policy. Only a verified worker certificate supplies a peer name.
use std::collections::HashMap;
use std::convert::Infallible;
use std::error::Error;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use crate::lua::Budget;
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited, combinators::UnsyncBoxBody};
use hyper::body::{Body, Frame};
use hyper::{Request, Response};
use hyper_util::rt::{TokioIo, TokioTimer};
use mlua::{Function, Lua, LuaSerdeExt, LuaString, Table, Value};
use ring::digest::{SHA256, digest};
use serde::Deserialize;
use tenon_client::proxy::Tls;
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, mpsc, oneshot};
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};
use tokio_rustls::TlsAcceptor;

const LIMIT: usize = 512 * 1024;
const WAIT: Duration = Duration::from_secs(15);

type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;
type Reply = Response<UnsyncBoxBody<Bytes, Infallible>>;
type Output = mlua::Result<(Option<u16>, Value)>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    listen: SocketAddr,
    tls: Tls,
    workers: SocketAddr,
    worker_tls: Tls,
    hosts: HashMap<String, Worker>,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Worker {
    Pin(String),
    Uri(String),
}

pub struct Server {
    listen: SocketAddr,
    tls: TlsAcceptor,
    workers: SocketAddr,
    worker_tls: TlsAcceptor,
    pins: HashMap<[u8; 32], String>,
    identities: HashMap<String, String>,
}

impl Server {
    pub fn load(path: &str) -> std::result::Result<Arc<Self>, Box<dyn Error>> {
        let config: Config = serde_json::from_slice(&std::fs::read(path)?)?;
        let mut pins = HashMap::new();
        let mut identities = HashMap::new();
        for (name, identity) in config.hosts {
            let pin = match identity {
                Worker::Uri(uri) => {
                    if uri.is_empty() || identities.insert(uri, name).is_some() {
                        return Err("empty or duplicate worker URI".into());
                    }
                    continue;
                }
                Worker::Pin(pin) => pin,
            };
            if pin.len() != 64 || !pin.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!("invalid worker pin for {name}").into());
            }
            let mut hash = [0; 32];
            for (i, byte) in hash.iter_mut().enumerate() {
                *byte = u8::from_str_radix(&pin[2 * i..2 * i + 2], 16)?;
            }
            if pins.insert(hash, name).is_some() {
                return Err("duplicate worker pin".into());
            }
        }
        let tls_error = |e: Box<dyn Error + Send + Sync>| -> Box<dyn Error> { e };
        Ok(Arc::new(Self {
            listen: config.listen,
            tls: config.tls.server().map_err(tls_error)?,
            workers: config.workers,
            worker_tls: config.worker_tls.server().map_err(tls_error)?,
            pins,
            identities,
        }))
    }

    // Called only after the dedicated worker mTLS acceptor verified this leaf.
    // Static installations pin the exact certificate. A fleet issuer instead
    // binds a single URI SAN to an allocation so its replacement can rekey.
    fn worker(
        &self,
        cert: &tokio_rustls::rustls::pki_types::CertificateDer<'_>,
    ) -> Option<&String> {
        if let Some(name) = self.pins.get(digest(&SHA256, cert).as_ref()) {
            return Some(name);
        }
        let leaf = webpki::EndEntityCert::try_from(cert).ok()?;
        let mut sans = leaf.valid_uri_names();
        let uri = sans.next()?;
        if sans.next().is_some() {
            return None;
        }
        self.identities.get(uri)
    }
}

pub struct Handler {
    pub lua: Lua,
    pub request: Function,
    pub budget: Arc<Budget>,
    pub permits: Arc<Semaphore>,
}

pub async fn serve(server: Arc<Server>, handler: Handler) -> Result<()> {
    let edge = TcpListener::bind(server.listen).await?;
    let workers = TcpListener::bind(server.workers).await?;
    let handler = Arc::new(handler);
    // Dropping the lease drops both listeners and aborts every connection, including streams.
    let mut connections = JoinSet::new();
    loop {
        let (socket, worker) = tokio::select! {
            socket = edge.accept() => (socket, false),
            socket = workers.accept() => (socket, true),
            _ = connections.join_next(), if !connections.is_empty() => continue,
        };
        let Ok((socket, _)) = socket else {
            sleep(Duration::from_millis(100)).await;
            continue;
        };
        let (server, handler) = (server.clone(), handler.clone());
        connections.spawn(async move {
            let accept = if worker {
                &server.worker_tls
            } else {
                &server.tls
            };
            let Ok(Ok(tls)) = timeout(WAIT, accept.accept(socket)).await else {
                return;
            };
            let peer = if worker {
                tls.get_ref()
                    .1
                    .peer_certificates()
                    .and_then(|chain| chain.first())
                    .and_then(|cert| server.worker(cert))
                    .cloned()
            } else {
                None
            };
            let service = hyper::service::service_fn(move |req| {
                let (handler, peer) = (handler.clone(), peer.clone());
                async move {
                    let reply = if worker && peer.is_none() {
                        text(403, "unknown worker")
                    } else {
                        handle(handler, peer, req).await.unwrap_or_else(|e| {
                            eprintln!("mortise: extension: {e}");
                            text(503, "backend unavailable")
                        })
                    };
                    Ok::<_, Infallible>(reply)
                }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .keep_alive(false)
                .timer(TokioTimer::new())
                .header_read_timeout(WAIT)
                .serve_connection(TokioIo::new(tls), service)
                .await;
        });
    }
}

fn text(status: u16, message: &'static str) -> Reply {
    Response::builder()
        .status(status)
        .header("content-type", "text/plain")
        .body(Full::new(Bytes::from_static(message.as_bytes())).boxed_unsync())
        .unwrap()
}

fn response(result: Output) -> Result<Reply> {
    let (status, body) = result?;
    let status = status.ok_or("handler returned no response")?;
    let (content_type, data) = match body {
        Value::String(s) => ("text/plain", Bytes::copy_from_slice(&s.as_bytes())),
        Value::Table(t) => ("application/json", Bytes::from(serde_json::to_vec(&t)?)),
        Value::Nil => ("text/plain", Bytes::new()),
        _ => return Err("expected a response string or table".into()),
    };
    Ok(Response::builder()
        .status(status)
        .header("content-type", content_type)
        .body(Full::new(data).boxed_unsync())?)
}

async fn handle<B>(
    handler: Arc<Handler>,
    peer: Option<String>,
    request: Request<B>,
) -> Result<Reply>
where
    B: Body<Data = Bytes>,
    B::Error: Into<Box<dyn Error + Send + Sync>>,
{
    let (head, body) = request.into_parts();
    let limit = if peer.is_some() { 32 << 20 } else { LIMIT };
    let data = match timeout(WAIT, Limited::new(body, limit).collect()).await {
        Ok(Ok(data)) => data,
        Ok(Err(_)) => return Ok(text(413, "request too large")),
        Err(_) => return Ok(text(408, "request timed out")),
    };
    // Slow uploads don't occupy a handler. Reject overload before parsing JSON
    // or allocating anything in the shared Lua heap.
    let Ok(permit) = handler.permits.clone().try_acquire_owned() else {
        return Ok(text(503, ""));
    };
    let lua = &handler.lua;
    let req = lua.create_table()?;
    req.set("listener", if peer.is_some() { "worker" } else { "edge" })?;
    req.set("peer", peer)?;
    req.set("method", head.method.as_str())?;
    req.set("path", head.uri.path())?;
    let query = lua.create_table()?;
    for (key, value) in form_urlencoded::parse(head.uri.query().unwrap_or("").as_bytes()) {
        query.set(key.as_ref(), value.as_ref())?;
    }
    req.set("query", query)?;
    let data = data.to_bytes();
    if !data.is_empty() {
        let Ok(body) = serde_json::from_slice::<serde_json::Value>(&data) else {
            return Ok(text(400, "expected JSON"));
        };
        if !body.is_object() && !body.is_array() && !body.is_null() {
            return Ok(text(400, "expected a JSON object or array"));
        }
        req.set("body", lua.to_value(&body)?)?;
    }
    drop(data);

    let (start, mut headers) = oneshot::channel();
    let mut start = Some(start);
    req.set(
        "start",
        lua.create_function_mut(move |lua, (req, status, kind): (Table, u16, String)| {
            let head = Response::builder()
                .status(status)
                .header("content-type", kind)
                .body(())
                .map_err(mlua::Error::runtime)?;
            let start = start
                .take()
                .ok_or_else(|| mlua::Error::runtime("response already started"))?;
            let (tx, rx) = mpsc::channel(2);
            req.set(
                "send",
                crate::fleet::register(lua, || {
                    lua.create_async_function(move |_, (_, bytes): (Table, LuaString)| {
                        let tx = tx.clone();
                        async move {
                            let Ok(slot) = tx.reserve().await else {
                                return Ok(false);
                            };
                            slot.send(Bytes::copy_from_slice(&bytes.as_bytes()));
                            Ok(true)
                        }
                    })
                })?,
            )?;
            start
                .send((head, rx))
                .map_err(|_| mlua::Error::runtime("request closed"))
        })?,
    )?;

    // The permit follows the producer into the response body, including when
    // a client disconnects while Lua is suspended.
    let mut task = Box::pin(async move {
        let _permit = permit;
        handler.budget.drive(handler.request.call_async(req)).await
    });
    let ((head, rx), result) = tokio::select! {
        Ok(started) = &mut headers => (started, None),
        result = &mut task => {
            // A short stream can start and finish in a single poll.
            let Ok(started) = headers.try_recv() else { return response(result) };
            (started, Some(result))
        }
    };
    let mut stream = Stream {
        rx,
        task: Some(task),
    };
    if let Some(result) = result {
        stream.finish(result);
    }
    Ok(head.map(|()| stream.boxed_unsync()))
}

// Hyper polls the producer only as fast as it can write. Dropping the response
// cancels Lua even when it is waiting on an upstream read rather than a send.
struct Stream<F> {
    rx: mpsc::Receiver<Bytes>,
    task: Option<Pin<Box<F>>>,
}

impl<F> Stream<F> {
    fn finish(&mut self, result: Output) {
        if let Err(e) = result {
            eprintln!("mortise: extension stream: {e}");
        }
        self.task = None;
        // The script can retain req.send after returning. Drain only the queued frames.
        self.rx.close();
    }
}

impl<F: Future<Output = Output>> Body for Stream<F> {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<std::result::Result<Frame<Bytes>, Infallible>>> {
        if let Some(task) = &mut self.task
            && let Poll::Ready(result) = task.as_mut().poll(cx)
        {
            self.finish(result);
        }
        self.rx.poll_recv(cx).map(|b| b.map(|b| Ok(Frame::data(b))))
    }
}

#[cfg(test)]
#[path = "../tests/unit/http.rs"]
mod tests;
