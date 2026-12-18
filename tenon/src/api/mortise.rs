//! Bind the *current* Blip offer, not a caller-selected audience or VM label,
//! to exactly one immutable tenant Controller. No delegation to the guest.
use super::*;
use crate::issuer::Workload;
use std::time::Instant;

const COMPUTE: &str = "compute.tenon.io";
const ORIGIN: &str = "mortise-system";

fn denied() -> ApiError {
    ApiError::unauthorized("inactive Mortise assignment")
}

fn text(v: &Value) -> Result<&str, ApiError> {
    v.as_str().filter(|s| !s.is_empty() && !bad_segment(s)).ok_or_else(denied)
}

// Read each cell as a batch. Never accept a tenant's own definitions with
// matching group/kind, even if a real managed definition was since installed.
async fn read<const N: usize>(
    store: &Store,
    uid: &str,
    keys: [(&str, &str, &str, &str); N],
) -> Result<[Value; N], ApiError> {
    let keys = keys.map(|(g, p, ns, name)| obj::scoped_data_key(g, p, uid, ns, name));
    let mut out = [const { Value::Null }; N];
    for (slot, row) in out.iter_mut().zip(store.get_many(keys.into()).await?) {
        let row = row.filter(|r| uid.is_empty() || r.access.managed()).ok_or_else(denied)?;
        let Data::Full(value) = row.data else { return Err(denied()) };
        *slot = value.into_value();
        if !slot["metadata"]["deletionTimestamp"].is_null() {
            return Err(denied());
        }
    }
    Ok(out)
}

pub(super) async fn assignment(api: &Api, vm: &Workload<'_>) -> Result<Value, ApiError> {
    if vm.namespace != "default" || vm.tenant.is_empty() {
        return Err(denied());
    }
    let [host, origin, network] = read(
        &api.platform().store,
        "",
        [
            (obj::BUILTIN_GROUP, "tenontenants", "", &format!("blip-host-{}", vm.node)),
            (obj::BUILTIN_GROUP, "tenontenants", "", ORIGIN),
            (COMPUTE, "sandboxnetworks", "", ORIGIN),
        ],
    )
    .await?;
    let source = text(&origin["metadata"]["uid"])?;
    let policy = &network["spec"];
    let image = policy["source"]["image"].as_str().and_then(|s| s.rsplit_once("@sha256:"));
    if host["metadata"]["uid"] != vm.tenant
        || host["metadata"]["labels"]["blip.tenon.io/infrastructure"] != "true"
        || origin["metadata"]["labels"]["mortise.tenon.io/execution"] != "true"
        || origin["metadata"]["annotations"]["blip.tenon.io/fabric"]
            != "default/tenant/mortise-system"
        || origin["spec"].as_object().is_none_or(|s| {
            s.keys().any(|k| !matches!(k.as_str(), "cell" | "limits" | "throughput"))
        })
        || policy["tenantUID"] != source
        || policy["egress"] != "Isolated"
        || !image.is_some_and(|(repo, hash)| {
            !repo.is_empty() && hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit())
        })
        || !policy["slices"][vm.tenant].is_string()
    {
        return Err(denied());
    }

    let destination = api.scoped_direct(vm.tenant, |_| true)?;
    let [machine, node] = read(
        &destination.store,
        vm.tenant,
        [(COMPUTE, "virtualmachines", vm.namespace, vm.name), (COMPUTE, "bliphosts", "", vm.node)],
    )
    .await?;
    let meta = &machine["metadata"];
    let labels = &meta["labels"];
    let claim_name = text(&labels["compute.tenon.io/claim"])?;
    if meta["uid"] != vm.uid
        || labels["compute.tenon.io/node"] != vm.node
        || machine["spec"]["running"] != true
        || machine["status"]["phase"] != "Running"
        || node["status"]["ready"] != true
        || !node["status"]["session"].is_string()
        || node["status"]["session"] != machine["status"]["session"]
    {
        return Err(denied());
    }

    let [claim, attempt] = read(
        &destination.store,
        vm.tenant,
        [
            (COMPUTE, "virtualmachineclaims", vm.namespace, claim_name),
            (COMPUTE, "sandboxattempts", vm.namespace, claim_name),
        ],
    )
    .await?;
    let offered = &attempt["spec"];
    let offer = &offered["offer"];
    let sandbox = text(&offer["name"])?;
    let id = format!(
        "{source}/{}/{}",
        text(&offer["sandbox"])?,
        offer["attempt"].as_u64().ok_or_else(denied)?
    );
    let hash = ring::digest::digest(&ring::digest::SHA256, id.as_bytes());
    let expected: String = hash.as_ref()[..24].iter().map(|b| format!("{b:02x}")).collect();
    let claim_id = text(&claim["metadata"]["uid"])?;
    let annotations = &claim["metadata"]["annotations"];
    if offered["phase"] != "Offered"
        || claim_name.strip_prefix("sb-") != Some(&expected)
        || offered["claimUID"] != claim_id
        || meta["annotations"]["compute.tenon.io/claim-uid"] != claim_id
        || annotations["compute.tenon.io/sandbox-attempt"] != claim_name
        || annotations["compute.tenon.io/claim-vm-uid"] != vm.uid
        || claim["status"]["virtualMachine"] != vm.name
        || claim["status"]["phase"] != "Ready"
        || offer["destination"] != vm.tenant
        || offer["origin"] != source
        || offer["image"] != policy["image"]
        || offer["class"] != policy["class"]
        || labels["compute.tenon.io/pool"] != offer["pool"]
        || claim["spec"]
            != json!({"pool":offer["pool"],"disks":[{"name":"root","snapshot":policy["image"]}]})
    {
        return Err(denied());
    }

    let service = api.scoped_direct(source, |_| true)?;
    let [placement, instance] = read(
        &service.store,
        source,
        [
            (COMPUTE, "sandboxplacements", "default", sandbox),
            (COMPUTE, "sandboxes", "default", sandbox),
        ],
    )
    .await?;
    let m = &instance["metadata"];
    if placement["spec"]["phase"] != "Offered"
        || placement["spec"]["readyClaimUID"] != claim_id
        || placement["spec"]["offer"] != *offer
        || m["uid"] != offer["sandbox"]
        || m["labels"]["mortise.tenon.io/guest"] != "true"
        || instance["spec"] != json!({"image":policy["image"],"class":policy["class"]})
    {
        return Err(denied());
    }
    let tenant = text(&m["labels"]["mortise.tenon.io/tenant"])?;
    let controller = text(&m["labels"]["mortise.tenon.io/controller"])?;
    let name = text(&m["annotations"]["mortise.tenon.io/name"])?;
    let target = api.scoped_direct(tenant, |_| true)?;
    let [definition] =
        read(&target.store, tenant, [("mortise.tenon.io", "controllers", "", name)]).await?;
    if definition["metadata"]["uid"] != controller {
        return Err(denied());
    }
    Ok(json!({"tenant":tenant,"controller":controller,"name":name,"member":vm.uid,
        "session":node["status"]["session"],"sandbox":m["uid"],"claim":claim_id}))
}

// Share a short positive lease across the replica's requests and watches. Never
// perform one cross-cell lookup per event or let cache hits extend a lease.
type Lease = Arc<tokio::sync::Mutex<Option<(Instant, Value)>>>;

#[derive(Default)]
pub(super) struct Guests(std::sync::Mutex<HashMap<String, Lease>>);

async fn check(api: &Api, claims: &Value) -> Result<(), ApiError> {
    let w = &claims["tenon"];
    let pin = &claims["mortise"];
    let vm = Workload {
        tenant: text(&w["tenantUID"])?,
        uid: text(&w["uid"])?,
        namespace: text(&w["namespace"])?,
        name: text(&w["name"])?,
        node: text(&w["node"])?,
    };
    // All the shard watches may refresh together. Only the first reader does I/O.
    let lease = {
        let mut guests = api.server.guests.0.lock().unwrap();
        if guests.len() >= 8192 && !guests.contains_key(vm.uid) {
            guests.retain(|_, entry| {
                !entry
                    .try_lock()
                    .is_ok_and(|l| l.as_ref().is_none_or(|(end, _)| *end <= Instant::now()))
            });
        }
        guests.entry(vm.uid.into()).or_default().clone()
    };
    let mut current = lease.lock().await;
    let now = Instant::now();
    if current.as_ref().is_some_and(|(end, active)| *end > now && active == pin) {
        return Ok(());
    }
    let active = assignment(api, &vm).await?;
    if active != *pin {
        return Err(denied());
    }
    *current = Some((now + Duration::from_secs(1), active));
    Ok(())
}

pub(super) async fn authenticate(
    api: &Api,
    uid: &str,
    token: &str,
) -> Result<(Identity, u64, Arc<Value>), ApiError> {
    let claims = api.server.issuer.as_ref().and_then(|i| i.guest(token)).ok_or_else(denied)?;
    let pin = &claims["mortise"];
    if pin["tenant"] != uid || uid.is_empty() {
        return Err(denied());
    }
    let controller = text(&pin["controller"])?;
    let user = match claims["aud"].as_str() {
        Some("mortise-script") => format!("controller:{controller}"),
        Some("mortise-runtime") => {
            format!("mortise:{controller}:{}:{}", text(&pin["member"])?, text(&pin["name"])?)
        }
        _ => return Err(denied()),
    };
    check(api, &claims).await?;
    Ok((
        Identity { user, groups: vec![] },
        claims["exp"].as_u64().ok_or_else(denied)?,
        Arc::new(claims),
    ))
}

pub(super) async fn live(api: &Api, claims: &Value) -> bool {
    check(api, claims).await.is_ok()
}
