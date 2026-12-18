//! A control loop over one resource type: it reconciles each object assigned to this host, never
//! the same object twice at once, and holds a finalizer so that deleting an object first undoes
//! what the loop did on the host. An object is assigned to one host by its node label, or, for
//! objects with a copy on each of several hosts, to each host labeled `hosts.compute.tenon.io/<host>`.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use tenon_client::{
    Api, Cached, Finalizer, MERGE_PATCH, Meta, Resource, finalizer, remove_finalizer,
};
use tokio::sync::Notify;

use crate::host::displaced;

pub const FINALIZER: &str = "compute.tenon.io/blip";

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Object<S> {
    pub api_version: String,
    pub kind: String,
    pub metadata: Meta,
    pub spec: S,
    pub status: Value,
}

impl<S: Default + Serialize + DeserializeOwned + Send + Sync + 'static> Resource for Object<S> {
    fn meta(&self) -> &Meta {
        &self.metadata
    }
}

pub trait Reconciler<S>: Send + Sync + 'static {
    const KIND: &'static str;
    const LABEL: &'static str;
    /// Converges the host to a live object. Ok is its new status; Err becomes phase Failed.
    fn reconcile(&self, obj: &Object<S>) -> impl Future<Output = Result<Value, String>> + Send;
    /// Removes what reconcile made on the host. The finalizer is dropped once this succeeds.
    fn finalize(&self, obj: &Object<S>) -> impl Future<Output = Result<(), String>> + Send;
}

pub struct Controller<T: Resource, I = ()> {
    api: Api<T>,
    node: String,
    /// Snapshot replicas use the same per-host key for assignment and finalization.
    replica: Option<String>,
    pub cache: Cached<T, I>,
}

impl<S, I> Controller<Object<S>, I>
where
    Object<S>: Resource,
    I: tenon_client::Index<Object<S>> + Default,
{
    /// Starts watching the objects that match `selector` in all namespaces. Only those labeled
    /// for `node` are reconciled; the others are there to read.
    pub fn new(api: Api<Object<S>>, selector: &str, node: &str) -> Self {
        Self {
            cache: tenon_client::Controller::indexed(&api, selector, I::default()),
            api,
            node: node.into(),
            replica: None,
        }
    }

    pub fn replicas(api: Api<Object<S>>, node: &str) -> Self {
        let key = format!("{}{node}", crate::HOSTS);
        let mut c = Self::new(api, &format!("{key}=true"), node);
        c.replica = Some(key);
        c
    }

    /// Runs `r` on up to `workers` objects at a time, and on all of them every `resync`. Any
    /// change to an object kicks the `dependents`.
    pub async fn run<R: Reconciler<S>>(
        self,
        r: R,
        workers: usize,
        resync: Duration,
        dependents: Vec<Arc<Notify>>,
    ) {
        let context = Arc::new((r, self.api, self.node, self.replica));
        self.cache
            .run_finalizing(workers, resync, dependents, move |obj| {
                let context = context.clone();
                async move {
                    let (r, api, node, replica) = &*context;
                    let (label, value, name, host) = match replica.as_deref() {
                        Some(key) => (key, "true", key, Some(node.as_str())),
                        None => (crate::NODE, node.as_str(), FINALIZER, None),
                    };
                    let meta = obj.meta();
                    if meta.labels.get(label).is_none_or(|v| v != value) || displaced() {
                        return false;
                    }
                    handle(r, api, &obj, name, host).await.unwrap_or_else(|e| {
                        eprintln!("{}/{}: {e}", meta.namespace, meta.name);
                        false
                    })
                }
            })
            .await;
    }
}

/// Handles one object with `finalizer`; with a `host`, its status is that host's entry.
/// Returns true only after cleanup and finalizer removal both succeed.
async fn handle<S, R: Reconciler<S>>(
    r: &R,
    api: &Api<Object<S>>,
    obj: &Object<S>,
    name: &str,
    host: Option<&str>,
) -> Result<bool, String>
where
    Object<S>: Resource,
{
    let m = obj.meta();
    let phase = finalizer(api, obj, name).await.map_err(|e| e.to_string())?;
    if displaced() {
        return Ok(false);
    }
    match phase {
        Finalizer::Pending => return Ok(false),
        Finalizer::Deleting => {
            r.finalize(obj).await?;
            if displaced() {
                return Ok(false);
            }
            remove_finalizer(api, obj, name)
                .await
                .map_err(|e| e.to_string())?;
            return Ok(true);
        }
        Finalizer::Live => {}
    }
    let start = std::time::Instant::now();
    let result = r.reconcile(obj).await;
    tenon_client::metrics::observe("blip_reconcile_duration_seconds", R::LABEL, start.elapsed());
    tenon_client::metrics::add(
        "blip_reconcile_errors_total",
        R::LABEL,
        result.is_err().into(),
    );
    let status = match (result, host) {
        (Ok(s), _) => s,
        (Err(e), None) => json!({"phase": "Failed", "message": e}),
        (Err(e), Some(h)) => json!({"hosts": {h: {"phase": "Failed", "message": e}}}),
    };
    // Only the returned fields count, so others (like other hosts' entries) are kept.
    if displaced() || applied(&status, &obj.status) {
        return Ok(false);
    }
    let mut patch = status_patch(&m.uid, status);
    let result = api.patch(&m.namespace, &m.name, MERGE_PATCH, &patch).await;
    // Redact the sent patch in place rather than cloning proofs for logging.
    let shown = &mut patch["status"];
    redact(shown);
    eprintln!("{} {}/{}: {shown}", R::KIND, m.namespace, m.name);
    result.map(|_| false).map_err(|e| e.to_string())
}

// A cached finalizer may already have been released by another worker. Tenon rejects a
// different UID, while allowing other replicas to advance the resource version.
fn status_patch(uid: &str, status: Value) -> Value {
    let mut patch = json!({"metadata": {"uid": uid}});
    patch["status"] = status;
    patch
}

/// Whether merging `patch` into `v` would change nothing.
pub fn applied(patch: &Value, v: &Value) -> bool {
    match patch {
        Value::Object(m) => m.iter().all(|(k, p)| applied(p, &v[k])),
        p => p == v,
    }
}

fn redact(v: &mut Value) {
    match v {
        Value::Object(m) => {
            m.remove("keys");
            m.remove("reuse");
            m.values_mut().for_each(redact);
        }
        Value::Array(a) => a.iter_mut().for_each(redact),
        _ => (),
    }
}

#[cfg(test)]
#[path = "../tests/unit/controller.rs"]
mod tests;
