//! Authenticate a guest route against records in this host's tenant. The VM's
//! claim label is a lookup key, never authority to speak for a Sandbox.
use super::*;
use serde::Serialize;
use tenon_client::Read;

pub(super) struct Binding {
    pub path: String,
    pub attempt: u64,
    pub claim: Value,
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

pub(super) async fn active_claim(
    client: &Client,
    destination: &str,
    vm: &str,
    name: &str,
) -> Result<(Object, Binding)> {
    // The live service already pins the claim label. Use it only as a lookup
    // key and read all three records together, even for the first hello.
    let claim = key(name);
    let rows = client
        .begin()
        .reads([
            Read::get(&api(client, "sandboxattempts"), &claim).peek(),
            Read::get(&api(client, "virtualmachineclaims"), &claim).peek(),
            Read::get(&api(client, "virtualmachines"), &key(vm)).peek(),
        ])
        .await?;
    check_route(destination, name, rows)
}

fn check_route(
    destination: &str,
    name: &str,
    rows: Vec<Option<Value>>,
) -> Result<(Object, Binding)> {
    let mut rows = rows.into_iter();
    let attempt = rows.next().flatten().ok_or("missing attempt")?;
    let claim = rows.next().flatten().ok_or("missing claim")?;
    let v: Object = serde_json::from_value(rows.next().flatten().ok_or("missing VM")?)?;
    if v.metadata.labels.get(CLAIM).map(String::as_str) != Some(name) {
        return Err("stale VM claim".into());
    }
    let binding = validate(destination, name, &attempt, claim)?;
    Ok((v, binding))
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

fn validate(destination: &str, name: &str, attempt: &Value, claim: Value) -> Result<Binding> {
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
    if let Some(init) = offer.init {
        expected["init"] = init.into();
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
    Ok(Binding {
        path: format!("/guest/{}/{}/{}", offer.origin, offer.name, offer.sandbox),
        attempt: offer.attempt,
        claim,
    })
}

#[cfg(test)]
#[path = "../../tests/unit/claim.rs"]
mod tests;
