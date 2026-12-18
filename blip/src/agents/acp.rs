//! The VMM's private vsock socket acts like an ACP subprocess's stdio.
//! One driver owns the socket, the transcript stream and the in-flight turn. Never
//! replay an uncertain prompt, even if the agent or Blip died mid-write.
use super::*;
use crate::fabric::Egress;
use tokio::sync::mpsc;

struct Capabilities {
    http_mcp: bool,
    restore: Option<&'static str>,
}

impl Capabilities {
    fn allow_mcp(&self, egress: Option<Egress>) -> bool {
        self.http_mcp && matches!(egress, Some(Egress::Internet | Egress::MeshOnly))
    }
}

struct Stream {
    socket: BufReader<UnixStream>,
    line: Vec<u8>,
}

impl Stream {
    async fn wait_for_listener(
        guest: &Guest,
        live: &Live,
        status: &mut watch::Receiver<crate::guest::Status>,
    ) -> Option<Self> {
        // Serving begins before disk hotplug. Probe even without a bootstrap
        // helper, but give the socket a fresh fast window on root handoff.
        let mut start = Instant::now();
        while live.active() {
            // Init can install the listener. A reboot in the same VMM revokes
            // its success, even during a probe or between ACP connections.
            let boot = *status.borrow_and_update();
            let eligible = !guest.init || (boot.userspace && boot.exit == Some(0));
            if eligible
                && let Ok(Ok(stream)) = timeout(Duration::from_secs(1), Self::connect(guest)).await
                && (!guest.init || matches!(status.has_changed(), Ok(false)))
            {
                return live.active().then_some(stream);
            }
            // Spread the probe budget across slow boots instead of jumping
            // from 25 ms straight to the non-agent interval after five seconds.
            let ms = match start.elapsed().as_secs() {
                _ if !eligible => 2000,
                0 => 25,
                1..=4 => 100,
                5..=19 => 200,
                _ => 2000,
            };
            tokio::select! {
                _ = sleep(Duration::from_millis(ms)) => (),
                changed = status.changed() => {
                    changed.ok()?;
                    if status.borrow().userspace {
                        start = Instant::now();
                    }
                }
            }
        }
        None
    }

    async fn connect(guest: &Guest) -> Result<Self> {
        let mut socket = BufReader::new(UnixStream::connect(&guest.path).await?);
        let port = if guest.workspace { 29799 } else { 29798 };
        socket
            .get_mut()
            .write_all(format!("CONNECT {port}\n").as_bytes())
            .await?;
        let mut ack = String::new();
        (&mut socket).take(64).read_line(&mut ack).await?;
        if !ack.starts_with("OK ") || !ack.ends_with('\n') {
            return Err("vsock not listening".into());
        }
        Ok(Self {
            socket,
            line: Vec::new(),
        })
    }

    // read_until preserves a partial frame across cancellation by select!.
    async fn receive(&mut self) -> Result<Value> {
        const MAX: usize = 8 * 1024 * 1024;
        let left = MAX - self.line.len();
        (&mut self.socket)
            .take(left as u64)
            .read_until(b'\n', &mut self.line)
            .await?;
        if self.line.last() != Some(&b'\n') {
            return Err(if self.line.len() == MAX {
                "oversize ACP frame"
            } else {
                "ACP disconnected"
            }
            .into());
        }
        let msg = serde_json::from_slice(&self.line)?;
        self.line.clear();
        Ok(msg)
    }

    async fn send(&mut self, msg: &Value) -> Result<()> {
        let mut bytes = serde_json::to_vec(msg)?;
        bytes.push(b'\n');
        timeout(WAIT, self.socket.get_mut().write_all(&bytes)).await??;
        Ok(())
    }

    async fn request(&mut self, id: u64, method: &str, params: Value) -> Result<Value> {
        self.send(&json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}))
            .await?;
        self.response(id, method).await
    }

    async fn response(&mut self, id: u64, method: &str) -> Result<Value> {
        loop {
            let mut msg = self.receive().await?;
            // session/load replays existing history. It is not new output.
            if msg.get("method").is_some() && msg.get("id").is_none() {
                continue;
            }
            if msg["id"] != id || !msg["result"].is_object() {
                return Err(format!("ACP {method} failed").into());
            }
            return Ok(msg["result"].take());
        }
    }

    async fn initialize(
        &mut self,
        hello: impl Future<Output = Result<Value>>,
    ) -> Result<Option<(Value, Capabilities)>> {
        // Queue only the constant, credential-free greeting while the control
        // plane authenticates the route. Don't consume a reply, expose a session
        // or open MCP until hello succeeds and confirms we aren't closing.
        self.send(&json!({"jsonrpc":"2.0","id":1,"method":"initialize",
            "params":{"protocolVersion":1,"clientCapabilities":{}}}))
            .await?;
        let hello = hello.await?;
        if hello["closing"] == true {
            return Ok(None);
        }
        let init = self.response(1, "initialize").await?;
        if init["protocolVersion"] != 1 {
            return Err("unsupported ACP version".into());
        }
        let caps = &init["agentCapabilities"];
        let restore = if caps["loadSession"] == true {
            Some("session/load")
        } else if caps["sessionCapabilities"]["resume"].is_object() {
            Some("session/resume")
        } else {
            None
        };
        let caps = Capabilities {
            http_mcp: caps["mcpCapabilities"]["http"] == true,
            restore,
        };
        Ok(Some((hello, caps)))
    }

    async fn start(
        &mut self,
        caps: Capabilities,
        session: Option<&str>,
        url: Option<&str>,
    ) -> Result<String> {
        let mut options = json!({"cwd":"/work","mcpServers":[]});
        if let Some(url) = url {
            options["mcpServers"] = json!([{"name":"tenon","type":"http","url":url,"headers":[]}]);
        }
        if let (Some(id), Some(method)) = (session, caps.restore) {
            options["sessionId"] = json!(id);
            self.request(2, method, options).await?;
            return Ok(id.to_string());
        }
        // A fresh ACP session still recovers turn delivery from the stream.
        let result = self.request(2, "session/new", options).await?;
        Ok(result["sessionId"]
            .as_str()
            .ok_or("missing sessionId")?
            .to_owned())
    }
}

impl Agent<'_> {
    async fn hello(&self) -> Result<Value> {
        // A socket-activated agent can beat both claim and placement readiness.
        // Retry the read-only hello on this stream rather than repeatedly
        // spawning a new guest process. Each attempt revalidates the route.
        let start = Instant::now();
        let mut delay = Duration::from_millis(25);
        loop {
            let result = self.call(json!({"op":"hello"})).await;
            if result.is_ok() || start.elapsed() >= WAIT || !self.live.active() {
                return result;
            }
            sleep(delay).await;
            delay = (delay * 2).min(Duration::from_millis(400));
        }
    }

    pub(super) async fn run(
        &self,
        status: &mut watch::Receiver<crate::guest::Status>,
    ) -> Result<()> {
        let Some(mut stream) = Stream::wait_for_listener(&self.guest, self.live, status).await
        else {
            return Ok(());
        };
        let deadline = Instant::now() + Duration::from_secs(120);
        let Some((hello, caps)) =
            tokio::time::timeout_at(deadline, stream.initialize(self.hello())).await??
        else {
            return Ok(());
        };
        let iface = &self.guest.iface;
        let egress = iface
            .address()
            .and_then(|a| self.relay.grants.borrow().mesh.egress(a));
        let (tx, mut rx) = mpsc::channel(16);
        let server = if caps.allow_mcp(egress) {
            mcp::Server::bind(iface, tx)
                .inspect_err(|e| eprintln!("agent {}: MCP unavailable: {e}", self.vm))
                .ok()
        } else {
            None
        };
        let drive = async {
            let url = server.as_ref().map(|s| s.url.as_str());
            let start = stream.start(caps, hello["session"].as_str(), url);
            let session = tokio::time::timeout_at(deadline, start).await??;
            let mut out = self.call(json!({"op":"ready","session":session})).await?;
            let mut driver = Driver {
                agent: self,
                stream,
                session,
                log: None,
                turn: None,
                cancelled: None,
                summary: Summary::default(),
                buffered: Vec::new(),
                requests: Vec::new(),
            };
            loop {
                let closing = out["closing"] == true;
                driver.control(out).await?;
                if closing {
                    // Give cancellation a chance to produce the last updates
                    // and turn boundary. Do not cancel a stream append.
                    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
                    while driver.turn.is_some() && tokio::time::Instant::now() < deadline {
                        tokio::select! {
                            _ = tokio::time::sleep_until(deadline) => break,
                            Some(event) = rx.recv() => driver.record(vec![event]).await?,
                            msg = driver.stream.receive() => match msg {
                                Ok(msg) => driver.message(msg).await?,
                                Err(_) => break,
                            }
                        }
                    }
                    driver.stream.socket.get_mut().shutdown().await?;
                    while let Ok(Ok(msg)) =
                        tokio::time::timeout_at(deadline, driver.stream.receive()).await
                    {
                        driver.message(msg).await?;
                    }
                    while let Ok(event) = rx.try_recv() {
                        driver.record(vec![event]).await?;
                    }
                    driver.record(Vec::new()).await?;
                    self.call(json!({"op":"close"})).await?;
                    return Ok(());
                }
                let poll =
                    self.call(json!({"op":"poll","turn":driver.turn,"cancelled":driver.cancelled}));
                tokio::pin!(poll);
                out = loop {
                    tokio::select! {
                        result=&mut poll=>break result?,
                        Some(event)=rx.recv()=>driver.record(vec![event]).await?,
                        msg=driver.stream.receive()=>{
                            driver.message(msg?).await?;
                        }
                    }
                };
            }
        };
        tokio::pin!(drive);
        if let Some(server) = &server {
            tokio::select! {
                r = &mut drive => return r,
                Err(e) = server.serve(self) => eprintln!("agent {}: MCP stopped: {e}", self.vm),
            }
        }
        drive.await
    }
}

#[derive(Default)]
struct Summary {
    text: String,
    truncated: bool,
}

impl Summary {
    fn trim(&mut self, limit: usize) {
        if self.text.len() > limit {
            let mut start = self.text.len() - limit;
            while !self.text.is_char_boundary(start) {
                start += 1;
            }
            self.text.drain(..start);
            self.truncated = true;
        }
    }

    fn complete(&mut self, reason: &str) -> Value {
        let mut end = reason.len().min(128);
        while !reason.is_char_boundary(end) {
            end -= 1;
        }
        // Control characters can expand sixfold in a 16 KiB JSON header.
        if serde_json::to_string(&self.text).unwrap().len() > 12 * 1024 {
            self.trim(2048);
        }
        let result = if reason == "end_turn" && !self.text.is_empty() {
            &self.text
        } else {
            &reason[..end]
        };
        json!({"stopReason":&reason[..end],"result":result,"truncated":self.truncated || end < reason.len()})
    }
}

#[derive(Debug)]
pub(super) enum Failure {
    Full,
    Unavailable(Box<dyn Error + Send + Sync>),
}

impl Failure {
    pub(super) fn reason(&self) -> &'static str {
        match self {
            Self::Full => "TranscriptFull",
            Self::Unavailable(_) => "TranscriptUnavailable",
        }
    }
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.reason())?;
        if let Self::Unavailable(e) = self {
            write!(f, ": {e}")?;
        }
        Ok(())
    }
}
impl Error for Failure {}

// Each append is conditional on the last acknowledged position. A lost reply
// ends this driver; its successor recovers from the last committed header.
struct Records {
    uid: String,
    tail: u64,
    last: Value,
}

impl Records {
    fn open(mut cursor: Value) -> Result<Self> {
        let uid = cursor["streamRef"]["uid"].as_str().ok_or("no stream UID")?;
        let tail = cursor["tail"].as_u64().ok_or("no stream tail")?;
        if tail > 0 && !cursor["headers"]["turn"].is_u64() {
            return Err("invalid transcript cursor".into());
        }
        Ok(Self {
            uid: uid.into(),
            tail,
            last: cursor["headers"].take(),
        })
    }

    fn turn(&self) -> u64 {
        self.last["turn"].as_u64().unwrap_or(0)
    }

    fn completed(&self, turn: u64) -> Option<&str> {
        if self.turn() == turn && self.last["type"] == "complete" {
            return self.last["result"].as_str();
        }
        None
    }

    fn batch(
        &self,
        events: Vec<Value>,
        turn: u64,
        mut completion: Value,
        limit: u64,
    ) -> Result<Value> {
        let mut bytes = self.last["bytes"].as_u64().unwrap_or(0);
        let mut records = Vec::with_capacity(events.len());
        for (i, mut event) in events.into_iter().enumerate() {
            event["seq"] = json!(self.tail + i as u64 + 1);
            event["time"] = json!(host::now());
            let mut payload = event.to_string();
            payload.push('\n');
            bytes += payload.len() as u64;
            // Mortise can relay one 17 MiB record, including its 16 KiB header.
            if bytes > limit || payload.len() > (17 << 20) - (16 << 10) {
                return Err(Failure::Full.into());
            }
            let mut h = if event["type"] == "complete" {
                completion.take()
            } else {
                Value::Null
            };
            h["type"] = event["type"].take();
            h["turn"] = json!(turn);
            h["bytes"] = json!(bytes);
            // A report-only turn starts with a child result, not a prompt.
            if event["acp"]["method"] == "session/prompt" && event["direction"] == "input" {
                h["dispatch"] = json!(true);
            }
            let mut record = json!({"headers":h});
            record["payload"] = Value::String(payload);
            records.push(record);
        }
        let mut batch = json!({"op":"append","uid":self.uid,"expectedTail":self.tail});
        batch["records"] = Value::Array(records);
        Ok(batch)
    }

    async fn append(
        &mut self,
        agent: &Agent<'_>,
        events: Vec<Value>,
        turn: u64,
        completion: Value,
    ) -> Result<()> {
        let count = events.len();
        let batch = self.batch(events, turn, completion, agent.relay.limit)?;
        let last = batch["records"][count - 1]["headers"].clone();
        let receipt = timeout(WAIT, agent.exchange(batch)).await??;
        if receipt["status"] == 413 {
            return Err(Failure::Full.into());
        }
        let end = self.tail + count as u64;
        if receipt["first"] != self.tail + 1 || receipt["last"] != end {
            return Err(format!("transcript append: {receipt}").into());
        }
        self.tail = end;
        self.last = last;
        Ok(())
    }
}

struct Driver<'a> {
    agent: &'a Agent<'a>,
    stream: Stream,
    session: String,
    log: Option<Records>,
    turn: Option<u64>,
    cancelled: Option<u64>,
    summary: Summary,
    buffered: Vec<Value>,
    requests: Vec<(Value, Value)>,
}

impl Driver<'_> {
    async fn record(&mut self, events: Vec<Value>) -> Result<()> {
        self.commit(events, Value::Null).await
    }

    async fn commit(&mut self, events: Vec<Value>, completion: Value) -> Result<()> {
        self.buffered.extend(events);
        if self.buffered.is_empty() {
            return Ok(());
        }
        let events = std::mem::take(&mut self.buffered);
        let turn = self.turn.unwrap_or(0);
        if let Some(log) = &mut self.log {
            log.append(self.agent, events, turn, completion).await?;
        }
        Ok(())
    }

    async fn send(&mut self, mut event: Value, mut msg: Value) -> Result<()> {
        msg["jsonrpc"] = json!("2.0");
        event["direction"] = json!("input");
        event["acp"] = msg.clone();
        self.record(vec![event]).await?;
        self.stream.send(&msg).await
    }

    async fn permissions(&self) -> Result<()> {
        let requests = self.requests.iter().map(|(_, r)| r).collect::<Vec<_>>();
        self.agent
            .call(json!({"op":"requests","requests":requests}))
            .await?;
        Ok(())
    }

    async fn finish(&mut self, text: &str) -> Result<()> {
        self.agent
            .call(json!({"op":"finish","turn":self.turn,"text":text}))
            .await?;
        self.turn = None;
        self.requests.clear();
        Ok(())
    }

    async fn prompt(&mut self, active: &Value) -> Result<()> {
        let turn = active["turn"].as_u64().ok_or("missing turn")?;
        self.turn = Some(turn);
        let log = if let Some(log) = &self.log {
            log
        } else {
            let log = self
                .agent
                .call(json!({"op":"cursor"}))
                .await
                .and_then(Records::open)
                .map_err(Failure::Unavailable)?;
            self.log.insert(log)
        };
        if let Some(result) = log.completed(turn).map(str::to_owned) {
            return self.finish(&result).await;
        }
        if log.turn() >= turn {
            let text = "Interrupted; delivery unknown";
            // Make this a terminal outcome too. If the finish acknowledgement
            // is lost, the next driver recovers it just like an ACP completion.
            self.commit(
                vec![json!({"type":"complete","turn":turn,"reason":"interrupted","text":text})],
                json!({"stopReason":"interrupted","result":text,"truncated":false}),
            )
            .await?;
            return self.finish(text).await;
        }
        self.summary = Summary::default();
        let mut events = vec![];
        let mut blocks = vec![];
        if let Some(text) = active["prompt"].as_str() {
            events.push(json!({"type":"prompt","turn":turn,"text":text}));
            blocks.push(json!({"type":"text","text":text}));
        }
        for report in active["reports"].as_array().ok_or("missing reports")? {
            let mut event = report.clone();
            event["type"] = json!("result");
            events.push(event);
            blocks.push(json!({"type":"text","text":format!("Child result: {report}")}));
        }
        let msg = json!({"jsonrpc":"2.0","method":"session/prompt","id":turn+2,"params":{"sessionId":self.session,"prompt":blocks}});
        events[0]["direction"] = json!("input");
        events[0]["acp"] = msg.clone();
        self.record(events).await?;
        self.stream.send(&msg).await
    }

    async fn control(&mut self, out: Value) -> Result<()> {
        if self.turn.is_none() && out["active"].is_object() {
            self.prompt(&out["active"]).await?;
        }
        let mut dirty = false;
        if let Some(answers) = out["answers"].as_array() {
            for a in answers {
                if let Some(i) = self
                    .requests
                    .iter()
                    .position(|(_, r)| r["id"] == a["request"])
                {
                    let (id, _) = self.requests.remove(i);
                    let mut event = a.clone();
                    event["type"] = json!("decision");
                    self.send(event,json!({"id":id,"result":{"outcome":{"outcome":"selected","optionId":a["option"]}}})).await?;
                    dirty = true;
                }
            }
        }
        if let Some(turn) = self.turn
            && self.cancelled != self.turn
            && (out["cancel"] == turn || out["closing"] == true)
        {
            self.cancelled = self.turn;
            self.send(
                json!({"type":"cancel","turn":turn}),
                json!({"method":"session/cancel","params":{"sessionId":self.session}}),
            )
            .await?;
            while let Some((id, _)) = self.requests.pop() {
                self.reject(id).await?;
                dirty = true;
            }
        }
        if dirty {
            self.permissions().await?;
        }
        Ok(())
    }

    async fn reject(&mut self, id: Value) -> Result<()> {
        self.send(
            json!({"type":"decision","outcome":"cancelled"}),
            json!({"id":id,"result":{"outcome":{"outcome":"cancelled"}}}),
        )
        .await
    }

    async fn message(&mut self, msg: Value) -> Result<()> {
        let p = &msg["params"];
        let u = &p["update"];
        let mut event = match msg["method"].as_str() {
            None => {
                let turn = self.turn.ok_or("unexpected ACP reply")?;
                if msg["id"] != turn + 2 {
                    return Err("wrong ACP reply".into());
                }
                let reason = msg["result"]["stopReason"].as_str().unwrap_or("error");
                let mut events = vec![];
                if let Some(error) = msg.get("error") {
                    events.push(json!({"type":"error","turn":turn,"text":error.to_string()}));
                }
                events.push(json!({"type":"complete","turn":turn,"reason":reason,"direction":"output","acp":msg}));
                let completion = self.summary.complete(reason);
                let result = completion["result"].as_str().unwrap().to_owned();
                self.commit(events, completion).await?;
                return self.finish(&result).await;
            }
            Some("session/request_permission") => {
                let title = p["toolCall"]["title"]
                    .as_str()
                    .unwrap_or("permission")
                    .chars()
                    .take(512)
                    .collect::<String>();
                let mut request = json!({"id":token(),"title":title,"options":p["options"]});
                let id = msg["id"].clone();
                let reject = self.turn.is_none()
                    || self.cancelled == self.turn
                    || self.requests.len() >= 32
                    || request.to_string().len() > 1800
                    || !p["options"].is_array();
                if !reject {
                    self.requests.push((id.clone(), request.clone()));
                }
                request["type"] = json!("permission");
                request["direction"] = json!("output");
                request["acp"] = msg;
                self.record(vec![request]).await?;
                if reject {
                    return self.reject(id).await;
                }
                return self.permissions().await;
            }
            Some(_) if msg.get("id").is_some() => {
                self.record(vec![
                    json!({"type":"request","direction":"output","acp":msg}),
                ])
                .await?;
                return self.send(json!({"type":"error"}),json!({"id":msg["id"],"error":{"code":-32601,"message":"Unsupported method"}})).await;
            }
            Some("session/update") => match u["sessionUpdate"].as_str() {
                Some("agent_message_chunk") if u["content"]["type"] == "text" => {
                    let text = u["content"]["text"].as_str().unwrap_or_default();
                    self.summary.text.push_str(text);
                    self.summary.trim(4096);
                    json!({"type":"text","text":text})
                }
                Some("tool_call" | "tool_call_update") => {
                    json!({"type":"tool","name":u["title"],"id":u["toolCallId"],"status":u["status"],"content":u["content"]})
                }
                _ => json!({"type":"update"}),
            },
            _ => json!({"type":"notification"}),
        };
        event["direction"] = json!("output");
        event["acp"] = msg;
        // Coalesce notifications already in the socket buffer. Never wait
        // for another frame or defer a write that must precede VM input.
        if self.turn.is_some()
            && self.buffered.len() < 63
            && self.stream.socket.buffer().contains(&b'\n')
        {
            self.buffered.push(event);
            return Ok(());
        }
        self.record(vec![event]).await
    }
}

#[cfg(test)]
#[path = "../../tests/unit/acp.rs"]
mod tests;
