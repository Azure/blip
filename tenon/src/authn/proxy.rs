//! Tenant registration and optional, independent front-proxy and client trust domains.
//! Subject names and key identifiers only select candidates; webpki verifies the path.
use super::{Identity, TenantIssuer, enc, https_uri, items, store};
use hyper::HeaderMap;
use ring::digest::{SHA256, digest};
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::WebPkiClientVerifier;
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    DigitallySignedStruct, DistinguishedName, Error, RootCertStore, SignatureScheme,
    client::danger::HandshakeSignatureValid, crypto, pki_types::pem::PemObject,
};
use serde_json::Value;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;
use tokio::sync::watch;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Throughput {
    pub weight: u8,
    pub max_reads_in_flight: Option<usize>,
    pub max_writes_in_flight: Option<usize>,
    pub max_queued: usize,
    pub max_watches: usize,
    pub storage_percent: u8,
}

impl Throughput {
    pub const MAX_WATCHES: usize = 4096;
}

impl Default for Throughput {
    fn default() -> Self {
        Self {
            weight: 1,
            max_reads_in_flight: None,
            max_writes_in_flight: None,
            max_queued: 64,
            max_watches: Self::MAX_WATCHES,
            storage_percent: 25,
        }
    }
}

/// Registration data, independent of a node's clocks, balances and live verifiers.
struct Registration {
    cell: u32,
    storage_mb: Option<u64>,
    objects: Option<u64>,
    throughput: Throughput,
    limit: Option<RequestLimit>,
    anchors: BTreeSet<String>,
    credentials: Vec<CaBundle>,
}

#[derive(Clone, Copy)]
struct RequestLimit {
    rate: u64,
    burst: u64,
}

pub struct Tenant {
    pub cell: u32,
    pub storage_mb: Option<u64>,
    pub objects: Option<u64>,
    pub throughput: Throughput,
    bucket: Option<SharedBucket>,
    controllers: Arc<OnceLock<Mutex<Controllers>>>,
    revision: Option<String>,
    anchors: BTreeSet<String>,
    credentials: Vec<Arc<Proxy>>,
    pub(super) oidc: Vec<Arc<TenantIssuer>>,
}

/// Trust reserved for the platform and peer listeners, checked both at startup
/// and when a registration is written.
#[derive(Debug, Default)]
pub struct Reserved {
    pub anchors: BTreeSet<String>,
    pub peer_oidc: Option<(String, String)>,
}

// One process-local bucket per rate-limited UID, owned by its registration. No
// timers or separate UID table: refills are lazy and deletion drops the bucket.
type SharedBucket = Arc<Mutex<Bucket>>;

struct Bucket {
    rate: u64,
    burst: u64,
    last: Instant,
    credit: u128,
}

impl Bucket {
    // Nanotokens keep fractional refills exact. Even Duration::MAX in nanoseconds
    // times the maximum rate (10^9), plus a full burst (10^18), fits in u128.
    const TOKEN: u128 = 1_000_000_000;

    fn new(rate: u64, burst: u64, now: Instant) -> Self {
        Self { rate, burst, last: now, credit: burst as u128 * Self::TOKEN }
    }

    fn take(&mut self, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.last).as_nanos();
        self.last = self.last.max(now);
        self.credit =
            (self.credit + elapsed * self.rate as u128).min(self.burst as u128 * Self::TOKEN);
        if self.credit < Self::TOKEN {
            return false;
        }
        self.credit -= Self::TOKEN;
        true
    }
}

/// Nested under the tenant bucket. A script's replicas and token rotations
/// share one balance; rejected bursts must not spend the tenant's headroom.
struct Controllers {
    all: Bucket,
    scripts: HashMap<String, Bucket>,
    swept: Instant,
}

impl Controllers {
    fn new(parent: Option<&SharedBucket>, now: Instant) -> Self {
        // Keep the unconfigured path bounded. A platform operator can scale
        // both allowances with the existing tenant rate, without a new knob.
        let (rate, burst) = parent.map_or((1000, 200), |b| {
            let b = b.lock().unwrap();
            ((b.rate / 2).max(1), (b.burst / 2).max(1))
        });
        Self { all: Bucket::new(rate, burst, now), scripts: HashMap::new(), swept: now }
    }

    fn take(&mut self, uid: &str, now: Instant) -> bool {
        if now.saturating_duration_since(self.swept).as_secs() >= 30 {
            self.scripts.retain(|_, b| {
                now.saturating_duration_since(b.last).as_secs() < b.burst.div_ceil(b.rate)
            });
            self.swept = now;
        }
        if let Some(b) = self.scripts.get_mut(uid) {
            return b.take(now) && self.all.take(now);
        }
        if !self.all.take(now) {
            return false;
        }
        let rate = (self.all.rate / 2).max(1);
        let burst = (self.all.burst / 2).max(1);
        self.scripts.entry(uid.into()).or_insert_with(|| Bucket::new(rate, burst, now)).take(now)
    }
}

fn throughput(spec: &Value) -> Result<(Throughput, Option<RequestLimit>), String> {
    let mut t = Throughput::default();
    let Some(config) = spec.get("throughput") else {
        return Ok((t, None));
    };
    let fields = config.as_object().ok_or("spec.throughput must be an object")?;
    let (mut rate, mut burst) = (None, None);
    for (name, value) in fields {
        let number = |max| {
            value
                .as_u64()
                .filter(|n| (1..=max).contains(n))
                .ok_or_else(|| format!("spec.throughput.{name} must be an integer from 1 to {max}"))
        };
        match name.as_str() {
            "weight" => t.weight = number(64)? as u8,
            "maxReadsInFlight" => t.max_reads_in_flight = Some(number(u32::MAX as u64)? as usize),
            "maxWritesInFlight" => t.max_writes_in_flight = Some(number(u32::MAX as u64)? as usize),
            // At most half the node's shared queue in each regular API class.
            "maxQueued" => t.max_queued = number(1024)? as usize,
            "maxWatches" => t.max_watches = number(Throughput::MAX_WATCHES as u64)? as usize,
            "storagePercent" => t.storage_percent = number(100)? as u8,
            "requestsPerSecond" => rate = Some(number(1_000_000_000)?),
            "burst" => burst = Some(number(1_000_000_000)?),
            _ => return Err(format!("unknown spec.throughput.{name}")),
        }
    }
    let Some(rate) = rate else {
        if burst.is_some() {
            return Err("spec.throughput.burst requires spec.throughput.requestsPerSecond".into());
        }
        return Ok((t, None));
    };
    let burst = burst.unwrap_or_else(|| rate.div_ceil(10));
    Ok((t, Some(RequestLimit { rate, burst })))
}

struct CaBundle {
    names: Option<Vec<String>>,
    roots: Vec<CertificateDer<'static>>,
    trust: RootCertStore,
}

/// One tenant authentication method. Connections retain this exact registration so
/// changing a limit or rotating the other method's CA need not disconnect them.
pub struct Proxy {
    pub uid: String,
    names: Option<Vec<String>>,
    roots: Vec<CertificateDer<'static>>,
    verifier: Arc<dyn ClientCertVerifier>,
}

fn fields(der: &[u8]) -> Option<impl Iterator<Item = (u8, &[u8])>> {
    let tbs = items(items(der).next()?.1).next()?.1;
    Some(items(tbs).filter(|f| f.0 != 0xa0))
}

fn extension(der: &[u8], id: u8) -> Option<&[u8]> {
    let extensions = fields(der)?.find(|f| f.0 == 0xa3)?.1;
    items(items(extensions).next()?.1).find_map(|(_, e)| {
        let mut it = items(e);
        if it.next()? != (6, &[0x55, 0x1d, id][..]) {
            return None;
        }
        Some(it.find(|f| f.0 == 4)?.1)
    })
}

pub fn anchor_ids(roots: &[CertificateDer<'static>]) -> Result<BTreeSet<String>, String> {
    Ok(key_ids(&store(roots)?))
}

fn key_ids(trust: &RootCertStore) -> BTreeSet<String> {
    trust.roots.iter().map(|r| enc(digest(&SHA256, &r.subject_public_key_info).as_ref())).collect()
}

fn front_proxy(spec: &Value) -> Result<(&str, Vec<String>), String> {
    let pem = spec["caBundle"].as_str().ok_or("spec.frontProxy.caBundle must be PEM")?;
    let mut names: Vec<_> = spec["allowedNames"]
        .as_array()
        .filter(|a| !a.is_empty())
        .ok_or("spec.frontProxy.allowedNames is required")?
        .iter()
        .map(|v| {
            v.as_str()
                .filter(|s| !s.trim().is_empty())
                .map(String::from)
                .ok_or("invalid proxy name")
        })
        .collect::<Result<_, _>>()?;
    names.sort_unstable();
    names.dedup();
    Ok((pem, names))
}

pub(super) fn certificates(pem: &str) -> Result<Vec<CertificateDer<'static>>, String> {
    let mut roots = CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| "bad tenant CA PEM")?;
    // The trust set is independent of PEM formatting and bundle order.
    roots.sort_unstable_by(|a, b| a.as_ref().cmp(b.as_ref()));
    roots.dedup();
    if roots.is_empty()
        || roots.iter().any(|r| {
            extension(r, 19).and_then(|b| items(b).next()).and_then(|f| items(f.1).next())
                != Some((1, &[0xff][..]))
        })
    {
        return Err("tenant CA bundle requires CA certificates".into());
    }
    Ok(roots)
}

impl CaBundle {
    fn parse(pem: &str, names: Option<Vec<String>>) -> Result<Self, String> {
        let roots = certificates(pem)?;
        let trust = store(&roots)?;
        Ok(Self { names, roots, trust })
    }

    fn publish(self, uid: &str) -> Result<Proxy, String> {
        let verifier = WebPkiClientVerifier::builder(Arc::new(self.trust))
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Proxy { uid: uid.into(), names: self.names, roots: self.roots, verifier })
    }
}

impl Reserved {
    fn check(
        &self,
        anchors: &BTreeSet<String>,
        has_audience: impl FnOnce(&str, &str) -> bool,
    ) -> Result<(), String> {
        if !anchors.is_disjoint(&self.anchors) {
            return Err("tenant CAs must be separate from platform and peer CAs".into());
        }
        if let Some((issuer, client)) = &self.peer_oidc
            && has_audience(issuer, client)
        {
            return Err("tenant OIDC audience must differ from the peer audience".into());
        }
        Ok(())
    }
}

impl Registration {
    fn parse(obj: &Value) -> Result<Self, String> {
        if obj.get("spec").is_some_and(|v| !v.is_object()) {
            return Err("spec must be an object".into());
        }
        let spec = &obj["spec"];
        let labels = &obj["metadata"]["labels"];
        if (labels["blip.tenon.io/infrastructure"] == "true"
            || labels["mortise.tenon.io/execution"] == "true")
            && ["clientCA", "frontProxy", "oidc"].iter().any(|k| spec.get(k).is_some())
        {
            return Err("infrastructure and execution tenants require platform delegation".into());
        }
        let cell = match spec.get("cell") {
            None => 0,
            Some(v) => v
                .as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .ok_or("spec.cell must be a uint32")?,
        };
        if let Some(limits) = spec.get("limits") {
            let fields = limits.as_object().ok_or("spec.limits must be an object")?;
            for (name, value) in fields {
                if !matches!(name.as_str(), "storageMB" | "objects") {
                    return Err(format!("unknown spec.limits.{name}"));
                }
                if !value.is_u64() {
                    return Err(format!("spec.limits.{name} must be a non-negative integer"));
                }
            }
        }
        let (throughput, limit) = throughput(spec)?;
        let mut anchors = BTreeSet::new();
        let mut credentials = Vec::new();
        let mut add = |pem: &str, names| -> Result<(), String> {
            let bundle = CaBundle::parse(pem, names)?;
            let mut ids = key_ids(&bundle.trust);
            if !anchors.is_disjoint(&ids) {
                return Err("spec.frontProxy and spec.clientCA must use distinct CA keys".into());
            }
            anchors.append(&mut ids);
            credentials.push(bundle);
            Ok(())
        };
        if let Some(front) = spec.get("frontProxy") {
            let (pem, names) = front_proxy(front)?;
            add(pem, Some(names))?;
        }
        if let Some(ca) = spec.get("clientCA") {
            add(ca.as_str().ok_or("spec.clientCA must be PEM")?, None)?;
        }
        Ok(Self {
            cell,
            storage_mb: spec["limits"]["storageMB"].as_u64(),
            objects: spec["limits"]["objects"].as_u64(),
            throughput,
            limit,
            anchors,
            credentials,
        })
    }
}

/// Check the same issuer options as `TenantIssuer::parse` using borrowed fields.
/// TLS clients, refresh locks and token caches belong to the published registry.
fn validate_issuers(spec: &Value) -> Result<&[Value], String> {
    let Some(config) = spec.get("oidc") else { return Ok(&[]) };
    let entries = config
        .as_array()
        .filter(|a| a.len() <= 8)
        .ok_or("spec.oidc must be an array of at most 8 issuers")?;
    for (i, entry) in entries.iter().enumerate() {
        for (name, v) in entry.as_object().ok_or("spec.oidc[] must be an object")? {
            let value = v
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| format!("invalid spec.oidc[].{name}"))?;
            match name.as_str() {
                "issuerURL" => {
                    if https_uri(value)?.query().is_some() {
                        return Err("OIDC issuer URL cannot contain a query".into());
                    }
                }
                "discoveryURL" => {
                    https_uri(value)?;
                }
                "caBundle" => {
                    store(&certificates(value)?)?;
                }
                "prefix" => {
                    if value.len() > 63
                        || !value.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
                    {
                        return Err("use a distinct spec.oidc[].prefix for each issuer".into());
                    }
                }
                "clientID" | "usernameClaim" | "groupsClaim" => {}
                _ => return Err(format!("unknown spec.oidc[].{name}")),
            }
        }
        entry.get("issuerURL").ok_or("spec.oidc[].issuerURL is required")?;
        entry.get("clientID").ok_or("spec.oidc[].clientID is required")?;
        if entries.len() != 1 && entry.get("prefix").is_none() {
            return Err("use a distinct spec.oidc[].prefix for each issuer".into());
        }
        if entries[..i]
            .iter()
            .any(|o| o["issuerURL"] == entry["issuerURL"] || o["prefix"] == entry["prefix"])
        {
            return Err("spec.oidc requires unique issuer URLs and prefixes".into());
        }
    }
    Ok(entries)
}

impl Tenant {
    /// Validate the write and return its complete cross-tenant CA membership.
    pub(crate) fn validate(obj: &Value, reserved: &Reserved) -> Result<BTreeSet<String>, String> {
        let registration = Registration::parse(obj)?;
        let issuers = validate_issuers(&obj["spec"])?;
        reserved.check(&registration.anchors, |issuer, client| {
            issuers.iter().any(|o| o["issuerURL"] == issuer && o["clientID"] == client)
        })?;
        Ok(registration.anchors)
    }

    fn publish(obj: &Value, uid: &str, old: Option<&Self>) -> Result<Self, String> {
        let r = Registration::parse(obj)?;
        let oidc = TenantIssuer::parse(&obj["spec"], old.map_or(&[], |t| &t.oidc))?;
        let mut credentials = Vec::with_capacity(r.credentials.len());
        for bundle in r.credentials {
            let prior = old.and_then(|t| {
                t.credentials.iter().find(|p| p.roots == bundle.roots && p.names == bundle.names)
            });
            credentials.push(match prior {
                Some(p) => p.clone(),
                None => Arc::new(bundle.publish(uid)?),
            });
        }
        // A UID keeps both balances through policy edits and credential rotations.
        // Only enabling, disabling or changing the effective limit resets them.
        let same_limit = old.filter(|t| match (&t.bucket, r.limit) {
            (Some(b), Some(limit)) => {
                let b = b.lock().unwrap();
                (b.rate, b.burst) == (limit.rate, limit.burst)
            }
            (None, None) => true,
            _ => false,
        });
        let bucket = match same_limit {
            Some(t) => t.bucket.clone(),
            None => {
                r.limit.map(|l| Arc::new(Mutex::new(Bucket::new(l.rate, l.burst, Instant::now()))))
            }
        };
        Ok(Self {
            cell: r.cell,
            storage_mb: r.storage_mb,
            objects: r.objects,
            throughput: r.throughput,
            bucket,
            controllers: same_limit.map(|t| t.controllers.clone()).unwrap_or_default(),
            revision: obj["metadata"]["resourceVersion"].as_str().map(str::to_owned),
            anchors: r.anchors,
            credentials,
            oidc,
        })
    }

    pub(crate) fn trusts(&self, issuer: &Arc<TenantIssuer>) -> bool {
        self.oidc.iter().any(|o| Arc::ptr_eq(o, issuer))
    }

    pub(crate) fn trusts_proxy(&self, p: &Arc<Proxy>) -> bool {
        self.credentials.iter().any(|current| Arc::ptr_eq(current, p))
    }

    pub(crate) fn allow_request(&self) -> bool {
        self.bucket.as_ref().is_none_or(|b| b.lock().unwrap().take(Instant::now()))
    }

    pub(crate) fn allow_controller(&self, uid: &str) -> bool {
        let now = Instant::now();
        self.controllers
            .get_or_init(|| Mutex::new(Controllers::new(self.bucket.as_ref(), now)))
            .lock()
            .unwrap()
            .take(uid, now)
    }
}

impl Proxy {
    /// Construct the front-proxy credential of a tenant.
    pub fn new(obj: &Value) -> Result<Self, String> {
        let (pem, names) = front_proxy(&obj["spec"]["frontProxy"])?;
        CaBundle::parse(pem, Some(names))?
            .publish(obj["metadata"]["uid"].as_str().unwrap_or_default())
    }

    /// Validate the registration and return the keys for the cross-tenant unique index.
    pub fn anchors(obj: &Value) -> Result<BTreeSet<String>, String> {
        Tenant::validate(obj, &Reserved::default())
    }

    pub fn is_direct(&self) -> bool {
        self.names.is_none()
    }

    pub fn allows(&self, cn: &str) -> bool {
        self.names.as_ref().is_some_and(|names| names.iter().any(|n| n == cn))
    }

    pub fn identity(&self, h: &HeaderMap) -> Option<Identity> {
        if self.is_direct() {
            return None;
        }
        let mut users = h.get_all("x-remote-user").iter();
        let user = users.next()?.to_str().ok()?;
        if user.is_empty() || users.next().is_some() {
            return None;
        }
        let mut groups = Vec::new();
        for group in h.get_all("x-remote-group") {
            let g = group.to_str().ok()?;
            if !g.is_empty() && g != "system:authenticated" {
                groups.push(format!("k8s:{g}"));
            }
        }
        Some(Identity { user: format!("k8s:{user}"), groups })
    }

    pub fn strip(h: &mut HeaderMap) {
        let keys: Vec<_> =
            h.keys().filter(|n| n.as_str().starts_with("x-remote-")).cloned().collect();
        for k in keys {
            h.remove(k);
        }
    }
}

#[derive(Clone, Default)]
pub struct Registry {
    pub tenants: HashMap<String, Arc<Tenant>>,
    subjects: HashMap<Vec<u8>, Vec<Arc<Proxy>>>,
    keys: HashMap<Vec<u8>, Vec<Arc<Proxy>>>,
    // Changes in the set of active UIDs affect only that cell's fleet streams.
    membership: HashMap<u32, u64>,
    pub reset: u64,
}

impl Registry {
    pub fn membership(&self, cell: u32) -> u64 {
        self.membership.get(&cell).copied().unwrap_or(self.reset)
    }

    /// Replace just the changed registrations and their credential index entries.
    /// The delta was parsed outside the registry lock and may reuse either verifier.
    /// Return whether any existing credential or watch scope could have expired.
    pub fn update<'a>(
        &mut self,
        changed: impl Iterator<Item = &'a String>,
        mut delta: Self,
        rev: u64,
    ) -> bool {
        // Keep reused credentials in place: a policy edit shouldn't scan every
        // tenant sharing a CA subject. Only append newly registered credentials.
        for index in [&mut delta.subjects, &mut delta.keys] {
            index.retain(|_, ps| {
                ps.retain(|p| !self.current(p));
                !ps.is_empty()
            });
        }
        let remove = |map: &mut HashMap<Vec<u8>, Vec<Arc<Proxy>>>, key: &[u8], p: &Arc<Proxy>| {
            if let Some(ps) = map.get_mut(key) {
                ps.retain(|other| !Arc::ptr_eq(other, p));
                if ps.is_empty() {
                    map.remove(key);
                }
            }
        };
        let mut invalidate = false;
        for uid in changed {
            let old = self.tenants.remove(uid);
            let before = old.as_ref().map(|t| t.cell);
            let after = delta.tenants.get(uid).map(|t| t.cell);
            if before != after {
                invalidate = true;
                for cell in before.into_iter().chain(after) {
                    self.membership.insert(cell, rev);
                }
            }
            if let (Some(old), Some(new)) = (&old, delta.tenants.get(uid)) {
                invalidate |= old.oidc.iter().any(|o| !new.trusts(o));
            }
            for p in old.iter().flat_map(|t| &t.credentials) {
                if delta.current(p) {
                    continue;
                }
                invalidate = true;
                for ca in &p.roots {
                    if let Some((_, name)) = fields(ca).and_then(|mut it| it.nth(4)) {
                        remove(&mut self.subjects, name, p);
                    }
                    if let Some((4, id)) = extension(ca, 14).and_then(|b| items(b).next()) {
                        remove(&mut self.keys, id, p);
                    }
                }
            }
        }
        self.tenants.extend(delta.tenants);
        for (name, ps) in delta.subjects {
            self.subjects.entry(name).or_default().extend(ps);
        }
        for (key, ps) in delta.keys {
            self.keys.entry(key).or_default().extend(ps);
        }
        invalidate
    }

    pub fn current(&self, p: &Arc<Proxy>) -> bool {
        self.current_tenant(p).is_some()
    }

    pub(crate) fn current_tenant(&self, p: &Arc<Proxy>) -> Option<&Arc<Tenant>> {
        self.tenants.get(&p.uid).filter(|t| t.trusts_proxy(p))
    }

    /// Recheck stored registrations on startup: the platform or peer keys may have changed.
    pub fn check_reserved(&self, reserved: &Reserved) -> Result<(), String> {
        let mut seen = HashSet::new();
        for tenant in self.tenants.values() {
            reserved.check(&tenant.anchors, |issuer, client| {
                tenant.oidc.iter().any(|o| o.matches(issuer, client))
            })?;
            if tenant.anchors.iter().any(|key| !seen.insert(key)) {
                return Err("tenant CA keys must be unique across tenants".into());
            }
        }
        Ok(())
    }

    pub fn build<'a>(objects: impl Iterator<Item = &'a Value>, old: &Self) -> Self {
        let mut registry = Self::default();
        for o in objects.filter(|o| o["metadata"]["deletionTimestamp"].is_null()) {
            let Some(uid) = o["metadata"]["uid"].as_str().filter(|s| !s.is_empty()) else {
                continue;
            };
            let prior = old.tenants.get(uid);
            let rv = o["metadata"]["resourceVersion"].as_str();
            let tenant = match prior.filter(|t| rv.is_some() && rv == t.revision.as_deref()) {
                Some(t) => t.clone(),
                None => match Tenant::publish(o, uid, prior.map(Arc::as_ref)) {
                    Ok(t) => Arc::new(t),
                    Err(_) => continue,
                },
            };
            for p in &tenant.credentials {
                for ca in &p.roots {
                    if let Some((_, name)) = fields(ca).and_then(|mut it| it.nth(4)) {
                        registry.subjects.entry(name.to_owned()).or_default().push(p.clone());
                    }
                    if let Some((4, id)) = extension(ca, 14).and_then(|b| items(b).next()) {
                        registry.keys.entry(id.to_owned()).or_default().push(p.clone());
                    }
                }
            }
            registry.tenants.insert(uid.into(), tenant);
        }
        registry
    }

    fn resolve(
        &self,
        leaf: &CertificateDer<'_>,
        rest: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<Option<Arc<Proxy>>, Error> {
        let mut found: Option<Arc<Proxy>> = None;
        // For a leaf signed directly by a root, use its key ID to avoid trying every
        // identically named Kubernetes CA. With intermediates, webpki can build more
        // than one path and ignores key IDs, so check every possible root subject.
        let keyed = if rest.is_empty() {
            extension(leaf, 35)
                .and_then(|b| items(b).next())
                .and_then(|f| items(f.1).find(|f| f.0 == 0x80))
                .and_then(|k| self.keys.get(k.1))
        } else {
            None
        };
        for cert in std::iter::once(leaf).chain(rest) {
            let candidates = keyed.or_else(|| {
                let (_, issuer) = fields(cert)?.nth(2)?;
                self.subjects.get(issuer)
            });
            for p in candidates.into_iter().flatten() {
                if found.as_ref().is_some_and(|v| Arc::ptr_eq(v, p)) {
                    continue;
                }
                if p.verifier.verify_client_cert(leaf, rest, now).is_ok()
                    && found.replace(p.clone()).is_some()
                {
                    return Err(Error::General("ambiguous tenant CA".into()));
                }
            }
        }
        Ok(found)
    }
}

/// rustls proves possession. Repeat path classification after the handshake, including on
/// resumption. No root hints: thousands of clusters can have the same CA subject.
pub struct ClientAuth {
    pub registry: watch::Receiver<Arc<Registry>>,
    /// Platform --client-ca. Tenant client CAs live in the registry.
    pub direct: Option<Arc<dyn ClientCertVerifier>>,
    /// Delegated issuer for disposable workers. Never an administrator or tenant CA.
    pub services: Option<Arc<dyn ClientCertVerifier>>,
    /// Excluded even if a second path reaches an API client CA.
    pub peer: Option<Arc<dyn ClientCertVerifier>>,
}

impl ClientAuth {
    pub fn classify(
        &self,
        leaf: &CertificateDer<'_>,
        rest: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<Option<Arc<Proxy>>, Error> {
        let verifies =
            |v: &Arc<dyn ClientCertVerifier>| v.verify_client_cert(leaf, rest, now).is_ok();
        if self.peer.as_ref().is_some_and(verifies) {
            return Err(Error::General("peer CA not allowed for API clients".into()));
        }
        let mut platform = self.direct.as_ref().is_some_and(verifies);
        if self.services.as_ref().is_some_and(verifies) {
            let id = super::identity(leaf.as_ref());
            if platform || !service_identity(&id.user, &id.groups) {
                return Err(Error::General("invalid service identity".into()));
            }
            platform = true;
        }
        let registry = self.registry.borrow().clone();
        let proxy = registry.resolve(leaf, rest, now)?;
        if platform == proxy.is_some() {
            return Err(Error::General("untrusted or ambiguous client CA".into()));
        }
        Ok(proxy)
    }
}

fn service_identity(user: &str, groups: &[String]) -> bool {
    let numbered = |prefix, max| {
        user.strip_prefix(prefix)
            .is_some_and(|n| n.parse::<u16>().is_ok_and(|v| v <= max && v.to_string() == n))
    };
    (groups.is_empty() && (user == "azurevm:executor" || numbered("blip:blip-", 999)))
        || (groups == ["mortise"] && numbered("mortise:mortise-", 1002))
}

impl std::fmt::Debug for ClientAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ClientAuth")
    }
}

fn algorithms() -> crypto::WebPkiSupportedAlgorithms {
    crypto::ring::default_provider().signature_verification_algorithms
}

impl ClientCertVerifier for ClientAuth {
    fn client_auth_mandatory(&self) -> bool {
        // Any tenant can enable bearer authentication while this node is running.
        false
    }
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }
    fn verify_client_cert(
        &self,
        leaf: &CertificateDer<'_>,
        rest: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        self.classify(leaf, rest, now).map(|_| ClientCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        crypto::verify_tls12_signature(msg, cert, sig, &algorithms())
    }
    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        crypto::verify_tls13_signature(msg, cert, sig, &algorithms())
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        algorithms().supported_schemes()
    }
}

#[cfg(test)]
#[path = "../../tests/unit/authn_proxy.rs"]
mod tests;
