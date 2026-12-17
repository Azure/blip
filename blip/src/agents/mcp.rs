//! One HTTP MCP endpoint per VM, scoped to a single ACP connection. The
//! guest can call only the three delegation tools.
use super::*;
use bytes::Bytes;
use futures_util::{StreamExt, stream::FuturesUnordered};
use http_body_util::Full;
use hyper::{Method, Response, body::Incoming};
use hyper_util::rt::TokioIo;
use socket2::{Domain, Socket, Type};
use std::convert::Infallible;
use std::net::Ipv4Addr;
use tokio::net::TcpListener;
use tokio::sync::mpsc;

type Reply = Response<Full<Bytes>>;

fn reply(status: u16, text: impl Into<Bytes>) -> Reply {
    Response::builder()
        .status(status)
        .body(Full::new(text.into()))
        .unwrap()
}

fn response(value: Value) -> Reply {
    let mut r = reply(200, value.to_string());
    r.headers_mut()
        .insert("content-type", "application/json".parse().unwrap());
    r
}

fn tools() -> Value {
    let tool = |name: &str, description: &str, properties: Value| {
        let required = properties.as_object().unwrap().keys().collect::<Vec<_>>();
        json!({"name":name,"description":description,"inputSchema":{"type":"object","properties":properties,"required":required,"additionalProperties":false}})
    };
    json!([
        tool(
            "spawn",
            "Start a child Sandbox. Reuse the same key on retry. Its result arrives automatically.",
            json!({"key":{"type":"string"},"prompt":{"type":"string"}})
        ),
        tool(
            "inspect",
            "Get a direct child's uid, revision, active turn, permission requests and result.",
            json!({"name":{"type":"string"}})
        ),
        tool(
            "steer",
            "Send a child {uid,revision,id,prompt}, or replace prompt with cancel (turn number) or answer ({request,option}).",
            json!({"name":{"type":"string"},"instruction":{"type":"object"}})
        )
    ])
}

pub(super) struct Server {
    guest: Ipv4Addr,
    path: String,
    listener: TcpListener,
    events: mpsc::Sender<Value>,
    pub url: String,
}

impl Server {
    pub fn bind(iface: &crate::iface::Iface, events: mpsc::Sender<Value>) -> Result<Self> {
        let guest = iface.spec.ip.parse()?;
        let router = crate::iface::router(guest, iface.spec.prefix_length);
        let tap = crate::iface::tap(&iface.metadata.uid);
        let sock = Socket::new(Domain::IPV4, Type::STREAM, None)?;
        sock.set_reuse_address(true)?;
        sock.bind_device(Some(tap.as_bytes()))?;
        sock.set_nonblocking(true)?;
        let addr = SocketAddr::from((router, 29798));
        sock.bind(&addr.into())?;
        sock.listen(16)?;
        let path = format!("/{}", token());
        Ok(Self {
            guest,
            url: format!("http://{addr}{path}"),
            path,
            listener: TcpListener::from_std(sock.into())?,
            events,
        })
    }

    pub async fn serve(&self, agent: &Agent<'_>) -> Result<()> {
        let mut connections = FuturesUnordered::new();
        loop {
            tokio::select! {
                accepted=self.listener.accept(), if connections.len()<16 => {
                    let (socket,peer) = accepted?;
                    if peer.ip() != self.guest {continue;}
                    let handler=hyper::service::service_fn(|req| async {
                        Ok::<_,Infallible>(self.handle(agent,req).await)
                    });
                    connections.push(timeout(Duration::from_secs(20), hyper::server::conn::http1::Builder::new().keep_alive(false).serve_connection(TokioIo::new(socket),handler)));
                }
                _=connections.next(), if !connections.is_empty()=>(),
            }
        }
    }

    async fn handle(&self, agent: &Agent<'_>, req: Request<Incoming>) -> Reply {
        if req.uri().path() != self.path || req.headers().contains_key("origin") {
            return reply(403, "forbidden");
        }
        if req.method() != Method::POST {
            return reply(405, "expected POST");
        }
        let Ok(body) = Limited::new(req.into_body(), 65536).collect().await else {
            return reply(413, "too large");
        };
        let Ok(msg) = serde_json::from_slice::<Value>(&body.to_bytes()) else {
            return reply(400, "invalid JSON");
        };
        let Some(id) = msg.get("id") else {
            return reply(202, "");
        };
        let error = |code, message: &str| {
            response(json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}}))
        };
        let p = &msg["params"];
        let result = match msg["method"].as_str().unwrap_or_default() {
            "initialize" => {
                json!({"protocolVersion":p["protocolVersion"],"capabilities":{"tools":{}},"serverInfo":{"name":"tenon","version":"1"},"instructions":"Delegate independent tasks with spawn. End your turn to await reports. Children start from the original disk snapshots and cannot see your edits."})
            }
            "tools/list" => json!({"tools":tools()}),
            "tools/call" => {
                let mut args = p["arguments"].clone();
                let catalog = tools();
                let spec = catalog
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|t| t["name"] == p["name"]);
                let Some(keys) = spec.and_then(|t| t["inputSchema"]["required"].as_array()) else {
                    return error(-32602, "unknown tool");
                };
                if args.as_object().is_none_or(|m| {
                    m.len() != keys.len()
                        || keys.iter().any(|k| !m.contains_key(k.as_str().unwrap()))
                }) {
                    return error(-32602, "invalid arguments");
                }
                args["op"] = p["name"].clone();
                let out = match timeout(WAIT, agent.exchange(args)).await {
                    Ok(Ok(out)) => out,
                    _ => {
                        json!({"error":"Outcome unknown. Inspect or retry with the same key or instruction id."})
                    }
                };
                if p["name"] == "spawn" && out["name"].is_string() {
                    let _=self.events.send(json!({"type":"spawn","child":out["name"],"task":p["arguments"]["prompt"]})).await;
                }
                json!({"content":[{"type":"text","text":out.to_string()}],"isError":out.get("error").is_some()||out["closing"]==true})
            }
            "ping" => json!({}),
            _ => return error(-32601, "unknown method"),
        };
        response(json!({"jsonrpc":"2.0","id":id,"result":result}))
    }
}
