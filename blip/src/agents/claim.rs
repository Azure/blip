//! Authenticate a guest route against records in this host's tenant. The VM's
//! claim label is a lookup key, never authority to speak for a Sandbox.
use super::*;
use ring::digest::{SHA256, digest};
use serde::Serialize;
use tenon_client::{Api, Object, Read};

pub(super) struct Binding {
    pub path: String,
    pub attempt: u64,
    pub session: Value,
}

#[derive(Deserialize, Serialize)]
struct Offer {
    origin: String,
    sandbox: String,
    name: String,
    attempt: u64,
    destination: String,
    pool: String,
    image: String,
    class: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    init: Option<String>,
    disks: Vec<Disk>,
}

#[derive(Deserialize, Serialize)]
struct Disk {
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    snapshot: Option<String>,
    #[serde(rename = "sizeGiB", skip_serializing_if = "Option::is_none")]
    size_gib: Option<u64>,
    #[serde(rename = "readOnly", skip_serializing_if = "Option::is_none")]
    read_only: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    save: Option<String>,
}

impl Offer {
    fn claim_name(&self) -> String {
        let id = format!("{}/{}/{}", self.origin, self.sandbox, self.attempt);
        format!(
            "sb-{}",
            crate::hex(&digest(&SHA256, id.as_bytes()).as_ref()[..24])
        )
    }
}

const CLAIM: &str = "compute.tenon.io/claim";

impl Agent<'_> {
    pub(super) async fn authenticate(&self) -> Result<Binding> {
        if !self.live.active() {
            return Err("inactive".into());
        }
        // The live service pins the claim label. Use it only as a lookup
        // key and read all three records together, even for the first hello.
        let api = |resource| Api::<Object>::new(self.client, crate::API_VERSION, resource);
        let key = |name: &str| ("default".into(), name.into());
        let claim = key(&self.guest.claim);
        let rows = self
            .client
            .begin()
            .reads([
                Read::get(&api("sandboxattempts"), &claim).peek(),
                Read::get(&api("virtualmachineclaims"), &claim).peek(),
                Read::get(&api("virtualmachines"), &key(self.vm)).peek(),
            ])
            .await?;
        let binding = check_route(
            &self.relay.host,
            &self.guest,
            self.vm,
            self.uid,
            self.relay.local.session(),
            rows,
        )?;
        if !self.live.active() {
            return Err("stale VM".into());
        }
        Ok(binding)
    }
}

fn check_route(
    host: &Host,
    guest: &Guest,
    vm: &str,
    uid: &str,
    session: Value,
    rows: Vec<Option<Value>>,
) -> Result<Binding> {
    let mut rows = rows.into_iter();
    let attempt = rows.next().flatten().ok_or("missing attempt")?;
    let claim = rows.next().flatten().ok_or("missing claim")?;
    let v: Object = serde_json::from_value(rows.next().flatten().ok_or("missing VM")?)?;
    if v.metadata.labels.get(CLAIM) != Some(&guest.claim) {
        return Err("stale VM claim".into());
    }
    let offer = validate(&host.uid, &guest.claim, &attempt, &claim)?;
    let status = v.rest.get("status").ok_or("missing VM status")?;
    let annotations = &claim["metadata"]["annotations"];
    if session.is_null()
        || v.metadata.uid != uid
        || !v.metadata.deletion_timestamp.is_empty()
        || status["session"] != session
        || status["phase"] != "Running"
        || annotations["compute.tenon.io/claim-vm-uid"] != uid
        || annotations["compute.tenon.io/claim-vm"] != vm
        || annotations["compute.tenon.io/claim-interface-uid"] != guest.iface.metadata.uid
        || claim["status"]["node"] != host.name
        || claim["status"]["address"] != guest.iface.spec.ip
        || v.metadata
            .annotations
            .get("compute.tenon.io/claim-uid")
            .map(String::as_str)
            != claim["metadata"]["uid"].as_str()
    {
        return Err("stale VM".into());
    }
    Ok(Binding {
        path: format!("/guest/{}/{}/{}", offer.origin, offer.name, offer.sandbox),
        attempt: offer.attempt,
        session,
    })
}

// All three guest route segments are Tenon names or UIDs. In particular a
// private offer without a Sandbox name cannot be used for guest requests.
fn segment(s: &str) -> bool {
    s.len() <= 253
        && s.split('.').all(|p| {
            !p.is_empty()
                && !p.starts_with('-')
                && !p.ends_with('-')
                && p.bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        })
}

fn validate(destination: &str, name: &str, attempt: &Value, claim: &Value) -> Result<Offer> {
    let spec = &attempt["spec"];
    let offer = Offer::deserialize(&spec["offer"])?;
    let held = attempt["metadata"]["finalizers"]
        .as_array()
        .is_some_and(|fs| fs.iter().any(|f| f == "compute.tenon.io/sandbox"));
    if !held
        || !attempt["metadata"]["deletionTimestamp"].is_null()
        || spec["phase"] != "Offered"
        || spec["offer"] != json!(offer)
        || offer.destination != destination
        || offer.claim_name() != name
        || !segment(&offer.origin)
        || !segment(&offer.name)
        || !segment(&offer.sandbox)
    {
        return Err("inactive attempt".into());
    }
    // A matching name and spec alone cannot distinguish a recreated claim.
    let mut expected = json!({"pool":offer.pool, "disks":offer.disks});
    if let Some(init) = &offer.init {
        expected["init"] = init.as_str().into();
    }
    let m = &claim["metadata"];
    if m["uid"].as_str().is_none_or(str::is_empty)
        || spec["claimUID"] != m["uid"]
        || m["annotations"]["compute.tenon.io/sandbox-attempt"] != name
        || !m["deletionTimestamp"].is_null()
        || claim["status"]["phase"] != "Ready"
        || offer
            .disks
            .first()
            .is_none_or(|d| d.name != "root" || d.snapshot.is_none())
        || claim["spec"] != expected
    {
        return Err("inactive claim".into());
    }
    Ok(offer)
}

#[cfg(test)]
#[path = "../../tests/unit/claim.rs"]
mod tests;
