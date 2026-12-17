//! One immutable tenant Controller per VM. Only the script client enters the
//! interpreter runtime. The other client reads the assignment and owns leases.
use super::{Spec, Worker, parse, reporter, script, start_worker};
use crate::lua::Script;
use crate::{API_VERSION, Obj};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::Deserialize;
use serde_json::Value;
use std::error::Error;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tenon_client::runtime::{Load, Runtime};
use tenon_client::{Api, Client, Config, Election, ElectionOptions, identity};
use tokio::runtime::Handle;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};

const RUNTIME: &str = "mortise-runtime";
const SCRIPT: &str = "mortise-script";
const PORT: u32 = 29798;
const RECONCILES: usize = 8;

#[derive(Deserialize, PartialEq)]
struct Assignment {
    tenant: String,
    controller: String,
    name: String,
    member: String,
    sandbox: String,
}

struct Credentials {
    assignment: Assignment,
    expiry: SystemTime,
    runtime: Arc<str>,
    script: Arc<str>,
}

fn label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 63
        && !s.starts_with('-')
        && !s.ends_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn dns(s: &str) -> bool {
    s.len() <= 253 && s.split('.').all(label)
}

// The host identity service supplies the assignment. Tenon verifies the JWT
// signatures; check the binding here before using either token, including on renewal.
fn claims(token: &str, audience: &str) -> Option<(Assignment, SystemTime)> {
    #[derive(Deserialize)]
    struct Claims {
        aud: String,
        exp: u64,
        mortise: Assignment,
    }
    let mut parts = token.strip_prefix("mr1.")?.split('.');
    let (header, payload, signature) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some()
        || header.is_empty()
        || signature.is_empty()
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return None;
    }
    let bytes = URL_SAFE_NO_PAD.decode(payload).ok()?;
    let Claims {
        aud,
        exp,
        mortise: a,
    } = serde_json::from_slice(&bytes).ok()?;
    let expiry = UNIX_EPOCH.checked_add(Duration::from_secs(exp))?;
    (aud == audience
        && expiry > SystemTime::now()
        && label(&a.tenant)
        && label(&a.controller)
        && label(&a.member)
        && label(&a.sandbox)
        && dns(&a.name))
    .then_some((a, expiry))
}

impl Credentials {
    fn pair(
        runtime: String,
        script: String,
        previous: Option<&Assignment>,
    ) -> Result<Self, &'static str> {
        let (assignment, a) =
            claims(&runtime, RUNTIME).ok_or("invalid or expired runtime credential")?;
        let (other, b) = claims(&script, SCRIPT).ok_or("invalid or expired script credential")?;
        if assignment != other || previous.is_some_and(|p| p != &assignment) {
            return Err("Mortise assignment changed");
        }
        Ok(Self {
            assignment,
            expiry: a.min(b),
            runtime: runtime.into(),
            script: script.into(),
        })
    }

    async fn request(previous: Option<&Assignment>) -> Result<Self, &'static str> {
        loop {
            match tokio::join!(identity::token(RUNTIME), identity::token(SCRIPT)) {
                (Ok(runtime), Ok(script)) => return Self::pair(runtime, script, previous),
                (Err(e), _) | (_, Err(e)) => {
                    eprintln!("mortise: requesting workload identity: {e}")
                }
            }
            sleep(Duration::from_secs(5)).await;
        }
    }

    async fn renew(
        &self,
        runtime: watch::Sender<(Arc<str>, SystemTime)>,
        script: watch::Sender<(Arc<str>, SystemTime)>,
    ) -> Result<(), &'static str> {
        let mut expiry = self.expiry;
        loop {
            let remaining = expiry.duration_since(SystemTime::now()).unwrap_or_default();
            let next = timeout(remaining, async {
                sleep(Duration::from_secs(60)).await;
                Self::request(Some(&self.assignment)).await
            })
            .await
            .map_err(|_| "Mortise credentials expired")??;
            if SystemTime::now() >= expiry {
                return Err("Mortise credentials expired");
            }
            expiry = next.expiry;
            runtime.send_replace((next.runtime, expiry));
            script.send_replace((next.script, expiry));
        }
    }
}

fn load(name: &str, raw: &Value) -> Result<(Spec, Script), String> {
    if ["fleet", "serve", "perTenant", "cellReplay"]
        .iter()
        .any(|&k| raw[k] == true)
        || raw.get("tenantSelector").is_some()
        || raw.get("extensions").is_some()
    {
        return Err("guest Controllers cannot use platform or fleet features".into());
    }
    if raw["watches"].as_array().is_some_and(|w| w.len() > 8) {
        return Err("at most 8 guest watches".into());
    }
    let spec = parse(raw)?;
    for w in &spec.watches {
        if w.platform {
            return Err("guest Controllers cannot watch platform resources".into());
        }
        // These fields become URL path components, not selector text.
        if !w
            .api_version
            .split_once('/')
            .is_some_and(|(g, v)| dns(g) && label(v))
            || !label(&w.resource)
            || (!w.namespace.is_empty() && !label(&w.namespace))
            || w.name.is_empty()
            || w.name.len() > 63
            || w.selector.len() > 1024
        {
            return Err("invalid guest watch".into());
        }
    }
    let script = script(name, &spec, 16 << 20, Duration::from_millis(200), true)?;
    Ok((spec, script))
}

struct Replica {
    election: Election,
    task: JoinHandle<()>,
    _worker: Worker,
}

impl Replica {
    async fn start(
        a: &Assignment,
        control: Client,
        script: Client,
        heartbeat: Duration,
    ) -> Result<Self, Box<dyn Error>> {
        let control = control.tenant(&a.tenant);
        let script = script.tenant(&a.tenant);
        let api = Api::<Obj>::new(&control, API_VERSION, "controllers");
        let mut controller = api.get("", &a.name).await?;
        if controller.metadata.name != a.name
            || controller.metadata.uid != a.controller
            || !controller.metadata.deletion_timestamp.is_empty()
        {
            return Err("assigned Controller is gone or replaced".into());
        }
        let raw = controller.rest.remove("spec").unwrap_or_default();
        let worker = start_worker();
        let name = a.name.clone();
        let loaded = worker
            .0
            .spawn(async move {
                let (spec, lua) = load(&name, &raw)?;
                Ok::<_, String>((spec, lua, raw.to_string()))
            })
            .await?;
        let mut initial = Load::default();
        let shards = match &loaded {
            Ok((spec, _, _)) if spec.watches[0].scope == "all" => {
                1 << Runtime::home_for(&a.name, spec.home_shard)
            }
            Ok(_) => u64::MAX,
            Err(e) => {
                initial.error = e.chars().take(512).collect();
                eprintln!("mortise: {}: {}", a.name, initial.error);
                0
            }
        };
        let (load, sample) = watch::channel(initial);
        let clients = [control.clone(), script.clone()];
        let sandbox = Value::String(a.sandbox.clone());
        let mut last = 0;
        let options = ElectionOptions {
            heartbeat,
            // Election gives even a singleton two shards' worth of permits.
            // Let every guest slot commit independently in the same WAL turn.
            writes: RECONCILES / 2,
            shards,
            labels: [
                ("mortise.tenon.io/controller".into(), a.controller.clone()),
                ("mortise.tenon.io/guest".into(), "true".into()),
            ]
            .into(),
            member_state: Some(Box::new(move || {
                let mut state = serde_json::to_value(&*sample.borrow()).unwrap();
                state["sandbox"] = sandbox.clone();
                let count: u64 = clients.iter().map(|c| c.retry_stats().http_429).sum();
                state["throttled"] = (count != std::mem::replace(&mut last, count)).into();
                state
            })),
        };
        let election = Election::with_options(
            &control,
            &format!("mr-{}", a.controller),
            &a.member,
            options,
        )?;
        let membership = election.membership();
        let rt = Handle::current();
        let name = a.name.clone();
        let task = worker.0.spawn(async move {
            // Keep reporting a bad immutable script without opening any script watches.
            let Ok((spec, interpreter, raw)) = loaded else {
                return std::future::pending().await;
            };
            let runtime = Runtime {
                name: name.clone(),
                home_shard: spec.home_shard,
                spec: raw,
                watches: spec.watches,
                membership,
                group: shards,
                reconciles: Arc::new(Semaphore::new(RECONCILES)),
                share: RECONCILES,
                rt,
            };
            let mut lua = reporter(&runtime, (name, String::new(), false), None);
            interpreter
                .host()
                .bind_subresources(&runtime.watches, &script);
            lua.script = Some(interpreter);
            runtime.run_bounded(script, lua, load).await;
        });
        Ok(Self {
            election,
            task,
            _worker: worker,
        })
    }

    async fn shutdown(self) {
        self.task.abort();
        // Bound the wait for a synchronous callback to return to the worker.
        let _ = timeout(Duration::from_secs(3), self.task).await;
        self.election.shutdown().await;
    }
}

pub async fn run(config: Config) -> Result<(), Box<dyn Error>> {
    if config.fleet
        || !config.cert.is_empty()
        || !config.key.is_empty()
        || !config.token.is_empty()
        || !config.token_command.is_empty()
        || config.server_name.is_empty()
        || config.ca.is_empty()
        || config.ca.contains("://")
    {
        return Err(
            "--guest requires server_name and local ca, without credentials or fleet".into(),
        );
    }
    let mut term = signal(SignalKind::terminate())?;
    let stop = async {
        tokio::select! { _ = term.recv() => {}, _ = tokio::signal::ctrl_c() => {} }
    };
    tokio::pin!(stop);
    let creds = tokio::select! {
        _ = &mut stop => return Ok(()),
        result = Credentials::request(None) => result?,
    };
    let client = |token| {
        let (tx, rx) = watch::channel((token, creds.expiry));
        let c = Client::via_vsock(&config.server_name, &config.ca, PORT, rx)?;
        std::io::Result::Ok((tx, c))
    };
    let (runtime_tx, runtime) = client(creds.runtime.clone())?;
    let (script_tx, script) = client(creds.script.clone())?;
    let renew = creds.renew(runtime_tx, script_tx);
    tokio::pin!(renew);
    let mut replica = tokio::select! {
        _ = &mut stop => return Ok(()),
        r = &mut renew => return Ok(r?),
        r = Replica::start(&creds.assignment, runtime, script, Duration::from_secs(10)) => r?,
    };
    let result = tokio::select! {
        _ = &mut stop => Ok(()),
        r = &mut renew => r,
        _ = &mut replica.task => return Err("Controller worker stopped".into()),
    };
    replica.shutdown().await;
    Ok(result?)
}

#[cfg(test)]
#[path = "../../tests/unit/guest.rs"]
mod tests;
