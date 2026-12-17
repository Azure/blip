//! Platform and tenant client certificates, OIDC bearer tokens and front-proxy request headers.

use crate::api::Identity;
use hyper::HeaderMap;
use ring::signature::{self, RsaPublicKeyComponents, UnparsedPublicKey};
use rustls::RootCertStore;
use rustls::pki_types::pem::{Error as PemError, PemObject};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::WebPkiClientVerifier;
use rustls::server::danger::ClientCertVerifier;
use serde_json::Value;
use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Notify;

#[derive(Default, Clone, Eq, PartialEq)]
pub struct OidcFlags {
    pub issuer: String,
    pub client_id: String,
    pub username_claim: Option<String>,
    pub username_prefix: Option<String>,
    pub groups_claim: Option<String>,
    pub groups_prefix: String,
    pub ca_file: Option<String>,
    pub discovery_url: Option<String>,
}

pub fn load_roots(path: &str) -> Result<Vec<CertificateDer<'static>>, String> {
    let certs = load_certs(path).map_err(|e| format!("{path}: {e}"))?;
    (!certs.is_empty()).then_some(certs).ok_or(format!("{path}: no certificates"))
}

fn store(certs: &[CertificateDer<'static>]) -> Result<RootCertStore, String> {
    let mut roots = RootCertStore::empty();
    let (ok, _) = roots.add_parsable_certificates(certs.iter().cloned());
    (ok == certs.len()).then_some(roots).ok_or("bad CA certificate".into())
}

pub fn load_certs(path: &str) -> io::Result<Vec<CertificateDer<'static>>> {
    CertificateDer::pem_file_iter(path).and_then(Iterator::collect).map_err(pem_io)
}

pub fn load_key(path: &str) -> io::Result<PrivateKeyDer<'static>> {
    PrivateKeyDer::from_pem_file(path).map_err(pem_io)
}

fn pem_io(e: PemError) -> io::Error {
    match e {
        PemError::Io(e) => e,
        PemError::NoItemsFound => io::Error::other("no private key"),
        e => io::Error::new(io::ErrorKind::InvalidData, e),
    }
}

pub fn verifier(certs: &[CertificateDer<'static>]) -> Result<Arc<dyn ClientCertVerifier>, String> {
    let v = WebPkiClientVerifier::builder(Arc::new(store(certs)?)).build();
    v.map_err(|e| e.to_string())
}

/// True if `chain` (leaf first) verifies against the roots behind `v`.
pub fn chains(v: &dyn ClientCertVerifier, chain: &[CertificateDer<'static>]) -> bool {
    chain
        .split_first()
        .is_some_and(|(leaf, rest)| v.verify_client_cert(leaf, rest, UnixTime::now()).is_ok())
}

/// Client cert CN -> user, O -> groups. Minimal DER walk; no external X.509 crate.
pub fn identity(der: &[u8]) -> Identity {
    let mut id = Identity::default();
    // Certificate -> TBSCertificate -> 5th field after the optional [0] version: subject Name.
    let tbs = items(der).next().and_then(|c| items(c.1).next());
    let subject = tbs.and_then(|t| items(t.1).filter(|f| f.0 != 0xa0).nth(4));
    for (_, set) in subject.into_iter().flat_map(|s| items(s.1)).filter(|t| t.0 == 0x31) {
        for (_, atv) in items(set) {
            let mut f = items(atv);
            if let (Some((0x06, oid)), Some((_, v))) = (f.next(), f.next()) {
                let s = String::from_utf8_lossy(v).into_owned();
                match oid {
                    [0x55, 0x04, 0x03] => id.user = s,
                    [0x55, 0x04, 0x0a] => id.groups.push(s),
                    _ => {}
                }
            }
        }
    }
    id
}

/// The leaf certificate's notAfter as Unix seconds, from the same minimal DER walk as
/// `identity`. `None` if the certificate or its validity time is malformed (or before the epoch).
pub fn not_after(der: &[u8]) -> Option<u64> {
    let tbs = items(der).next().and_then(|c| items(c.1).next())?;
    // TBSCertificate: optional [0] version, serial, signature, issuer, validity, ...
    let validity = items(tbs.1).filter(|f| f.0 != 0xa0).nth(3)?;
    let (tag, value) = items(validity.1).nth(1)?;
    let s = std::str::from_utf8(value).ok()?;
    let (year, rest) = match (tag, s.len()) {
        (0x17, 13) => {
            let yy: u64 = s.get(..2)?.parse().ok()?;
            (if yy >= 50 { 1900 + yy } else { 2000 + yy }, s.get(2..)?)
        }
        (0x18, 15) => (s.get(..4)?.parse().ok()?, s.get(4..)?),
        _ => return None,
    };
    let rest = rest.strip_suffix('Z')?;
    if rest.len() != 10 || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n = |r: std::ops::Range<usize>| rest[r].parse::<u64>().ok();
    let (month, day, hour, min, sec) = (n(0..2)?, n(2..4)?, n(4..6)?, n(6..8)?, n(8..10)?);
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 59 {
        return None;
    }
    let days = days_from_civil(year as i64, month as i64, day as i64);
    u64::try_from(days * 86400 + (hour * 3600 + min * 60 + sec) as i64).ok()
}

/// Days since 1970-01-01 in the proleptic Gregorian calendar.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    era * 146097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719468
}

/// The DER TLVs (tag, value) concatenated in `b`.
fn items(b: &[u8]) -> impl Iterator<Item = (u8, &[u8])> {
    let mut i = 0;
    std::iter::from_fn(move || {
        let (&tag, &first) = (b.get(i)?, b.get(i + 1)?);
        i += 2;
        let mut len = first as usize;
        if first & 0x80 != 0 {
            let n = (first & 0x7f) as usize;
            let bytes = b.get(i..i + n).filter(|_| (1..=4).contains(&n))?;
            len = bytes.iter().fold(0, |l, &x| (l << 8) | x as usize);
            i += n;
        }
        let v = b.get(i..i.checked_add(len)?)?;
        i += len;
        Some((tag, v))
    })
}

mod proxy;
pub use proxy::{ClientAuth, Proxy, Registry, Reserved, Tenant, Throughput, anchor_ids};
mod tenant_oidc;
pub(crate) use tenant_oidc::TenantIssuer;

type Jwk = (Option<String>, Key);

enum Key {
    Rs(Vec<u8>, Vec<u8>),
    Es(Vec<u8>),
}

#[derive(Clone)]
pub(crate) struct Verified {
    pub identity: Identity,
    pub exp: u64,
}

pub struct Oidc {
    f: OidcFlags,
    tls: Arc<rustls::ClientConfig>,
    keys: Mutex<Arc<Vec<Jwk>>>,
    refresh: Notify,
    /// Verified tokens, for `SEEN_FOR` at most (never past `exp`): clients send one token
    /// with every request, and a signature check costs more than the request.
    seen: Mutex<HashMap<String, (Verified, u64)>>,
}

const SEEN_FOR: u64 = 10;
const SEEN_MAX: usize = 4096;

impl Oidc {
    /// Constructing a verifier is local: validating a registration must never
    /// start a refresh task, do DNS lookups or contact the issuer.
    fn new(f: OidcFlags, roots: impl Into<Arc<RootCertStore>>) -> Result<Self, String> {
        if f.client_id.trim().is_empty() {
            return Err("missing OIDC client ID".into());
        }
        if https_uri(&f.issuer)?.query().is_some() {
            return Err("OIDC issuer URL cannot contain a query".into());
        }
        if let Some(url) = &f.discovery_url {
            https_uri(url)?;
        }
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Self {
            f,
            tls: Arc::new(tls),
            keys: Mutex::default(),
            refresh: Notify::new(),
            seen: Mutex::default(),
        })
    }

    pub(crate) fn start_peer(f: &OidcFlags) -> Result<Arc<Oidc>, String> {
        let ca = f.ca_file.as_ref().ok_or("missing --peer-oidc-ca-file")?;
        let o = Arc::new(Self::new(f.clone(), store(&load_roots(ca)?)?)?);
        // Discovery and JWKS load in the background: an IdP outage must not stop the node from
        // starting. Until the first fetch succeeds there are no keys, so OIDC tokens are rejected.
        let r = o.clone();
        tokio::spawn(async move {
            loop {
                if let Err(e) = r.fetch().await {
                    eprintln!("tenon: oidc jwks refresh: {e}");
                }
                tokio::time::sleep(Duration::from_secs(10)).await;
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(300)) => {}
                    _ = r.refresh.notified() => {}
                }
            }
        });
        Ok(o)
    }

    async fn fetch(&self) -> Result<(), String> {
        let issuer = self.f.issuer.trim_end_matches('/');
        let disc = format!("{issuer}/.well-known/openid-configuration");
        let disc = get(&self.tls, self.f.discovery_url.as_deref().unwrap_or(&disc)).await?;
        if disc["issuer"].as_str() != Some(&self.f.issuer) {
            return Err("discovery issuer does not match the configured OIDC issuer".into());
        }
        let jwks = get(&self.tls, disc["jwks_uri"].as_str().ok_or("no jwks_uri")?).await?;
        let mut keys = vec![];
        for k in jwks["keys"].as_array().ok_or("no keys")? {
            if !key_issuer_matches(&self.f.issuer, k) {
                continue;
            }
            let b = |n: &str| k[n].as_str().and_then(b64);
            let key = match (k["kty"].as_str(), k["crv"].as_str(), b("x"), b("y")) {
                (Some("RSA"), ..) => b("n").zip(b("e")).map(|(n, e)| Key::Rs(n, e)),
                (Some("EC"), Some("P-256"), Some(x), Some(y)) if x.len() == 32 && y.len() == 32 => {
                    Some(Key::Es([&[4][..], &x, &y].concat()))
                }
                _ => None,
            };
            if let Some(key) = key.filter(|_| k["use"].as_str().is_none_or(|u| u == "sig")) {
                keys.push((k["kid"].as_str().map(str::to_string), key));
            }
        }
        *self.keys.lock().unwrap() = Arc::new(keys);
        self.seen.lock().unwrap().clear();
        Ok(())
    }

    pub(crate) fn verified(&self, token: &str, now: u64) -> Result<Verified, String> {
        if let Some((id, until)) = self.seen.lock().unwrap().get(token)
            && now < *until
        {
            return Ok(id.clone());
        }
        let (hdr, claims, sig) = parse_jwt(token)?;
        let id = self.verify_parsed(token, now, &hdr, &claims, &sig)?;
        let mut seen = self.seen.lock().unwrap();
        if seen.len() >= SEEN_MAX {
            seen.clear();
        }
        seen.insert(token.into(), (id.clone(), id.exp.min(now + SEEN_FOR)));
        Ok(id)
    }

    fn verify_parsed(
        &self,
        token: &str,
        now: u64,
        hdr: &Value,
        claims: &Value,
        sig: &[u8],
    ) -> Result<Verified, String> {
        if claims["iss"].as_str() != Some(&self.f.issuer) {
            return Err("wrong issuer".into());
        }
        let rs = match hdr["alg"].as_str() {
            Some("RS256") => true,
            Some("ES256") => false,
            _ => return Err("unsupported alg".into()),
        };
        let kid = hdr["kid"].as_str();
        let msg = &token.as_bytes()[..token.rfind('.').unwrap_or(0)];
        let keys = self.keys.lock().unwrap().clone();
        let mut cands = (keys.iter())
            .filter(|(k, key)| {
                matches!(key, Key::Rs(..)) == rs && kid.is_none_or(|_| k.as_deref() == kid)
            })
            .peekable();
        if cands.peek().is_none() {
            self.refresh.notify_one();
            return Err("no matching key".into());
        }
        let ok = cands.any(|(_, key)| match key {
            Key::Rs(n, e) => RsaPublicKeyComponents { n, e }
                .verify(&signature::RSA_PKCS1_2048_8192_SHA256, msg, sig)
                .is_ok(),
            Key::Es(pt) => UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, pt)
                .verify(msg, sig)
                .is_ok(),
        });
        ok.then_some(()).ok_or("bad signature")?;
        let id = check_claims(&self.f, claims, now)?;
        let exp = claims["exp"].as_f64().unwrap_or(0.0) as u64;
        Ok(Verified { identity: id, exp })
    }
}

// Entra can publish keys for several directories in one JWKS. Resolve its
// issuer template against the configured authority, never an unverified claim.
fn entra_directory(issuer: &str) -> Option<&str> {
    issuer.strip_prefix("https://login.microsoftonline.com/")?.strip_suffix("/v2.0")
}

fn key_issuer_matches(issuer: &str, key: &Value) -> bool {
    if entra_directory(issuer).is_none() {
        return true;
    }
    key.get("issuer")
        .is_none_or(|v| v == issuer || v == "https://login.microsoftonline.com/{tenantid}/v2.0")
}

/// Validates claims without checking a signature (also a fuzzing entry point).
#[doc(hidden)]
pub fn check_claims(f: &OidcFlags, c: &Value, now: u64) -> Result<Identity, String> {
    if c["iss"].as_str() != Some(&f.issuer) {
        return Err("wrong issuer".into());
    }
    if let Some(directory) = entra_directory(&f.issuer)
        && c["tid"].as_str() != Some(directory)
    {
        return Err("wrong Entra directory".into());
    }
    if !audience(c, &f.client_id) {
        return Err("wrong audience".into());
    }
    let now = now as f64;
    if c["exp"].as_f64().is_none_or(|e| now >= e) {
        return Err("token expired".into());
    }
    for k in ["nbf", "iat"] {
        if c.get(k).is_some_and(|v| v.as_f64().is_none_or(|t| t > now + 60.0)) {
            return Err(format!("{k} in the future"));
        }
    }
    let uc = f.username_claim.as_deref().unwrap_or("sub");
    let name = c[uc].as_str().filter(|s| !s.is_empty());
    let name = name.ok_or("missing username claim")?;
    if uc == "email" && c.get("email_verified").is_some_and(|v| v != true) {
        return Err("email not verified".into());
    }
    let user = match f.username_prefix.as_deref() {
        Some("-") => name.to_string(),
        Some(p) => format!("{p}{name}"),
        None if uc == "email" => name.to_string(),
        None => format!("{}#{name}", f.issuer),
    };
    let g = f.groups_claim.as_ref().map_or(&Value::Null, |gc| &c[gc.as_str()]);
    let groups = match g {
        Value::Null => &[][..],
        Value::Array(a) => a,
        v => std::slice::from_ref(v),
    };
    let groups = (groups.iter())
        .map(|g| g.as_str().map(|g| format!("{}{g}", f.groups_prefix)))
        .collect::<Option<Vec<_>>>()
        .ok_or("bad groups claim")?;
    // An IdP must never mint system identities (e.g. a "system:masters" group claim).
    if user.starts_with("system:") || groups.iter().any(|g| g.starts_with("system:")) {
        return Err("identity prefix is reserved".into());
    }
    Ok(Identity { user, groups })
}

fn audience(c: &Value, client: &str) -> bool {
    let aud = |v: &Value| v.as_str() == Some(client);
    aud(&c["aud"]) || c["aud"].as_array().is_some_and(|a| a.iter().any(aud))
}

/// Decodes the unverified header, claims and signature of a compact JWS (also a fuzzing entry point).
#[doc(hidden)]
pub fn parse_jwt(token: &str) -> Result<(Value, Value, Vec<u8>), String> {
    let [h, p, s] = token.split('.').collect::<Vec<_>>()[..] else {
        return Err("malformed jwt".into());
    };
    let json = |s: &str| b64(s).and_then(|b| serde_json::from_slice::<Value>(&b).ok());
    let hdr = json(h).ok_or("bad header")?;
    let claims = json(p).ok_or("bad payload")?;
    let sig = b64(s).ok_or("bad sig")?;
    Ok((hdr, claims, sig))
}

/// Recognize the reserved bearer scheme even among conflicting credentials.
/// Leave validation (including duplicate headers) to the router.
pub(crate) fn mortise_bearer(h: &HeaderMap) -> Option<&[u8]> {
    let values = h.get_all(hyper::header::AUTHORIZATION).iter();
    values.flat_map(|v| v.as_bytes().split(|b| *b == b',')).find_map(|v| {
        let value = v.trim_ascii();
        let (scheme, token) = value.split_at(value.iter().position(u8::is_ascii_whitespace)?);
        let token = token.trim_ascii();
        (scheme.eq_ignore_ascii_case(b"bearer") && token.starts_with(b"mr1.")).then_some(token)
    })
}

/// Authenticate the connection credential. Bearer tokens require a tenant URL
/// and are checked by the router only on connections without a certificate.
pub fn authenticate(
    h: &mut HeaderMap,
    proxy: Option<&Proxy>,
    cert: Option<&Identity>,
) -> Option<Identity> {
    // The router must see conflicting front-proxy hints on a Mortise request.
    if cert.is_none() && proxy.is_none() && mortise_bearer(h).is_some() {
        return None;
    }
    // A tenant credential fixes the authentication method; never fall through to a
    // platform identity, even if a proxy omitted its headers or a client has no CN.
    let id = proxy.map(|p| {
        if !p.is_direct() {
            return p.identity(h);
        }
        let cert = cert.filter(|c| !c.user.trim().is_empty())?;
        Some(Identity {
            user: format!("mtls:{}", cert.user),
            groups: cert.groups.iter().map(|g| format!("mtls:{g}")).collect(),
        })
    });
    Proxy::strip(h);
    if let Some(id) = id {
        return id;
    }
    cert.cloned()
}

pub(crate) fn enc(b: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut s = String::new();
    for c in b.chunks(3) {
        let n = c.iter().enumerate().fold(0u32, |n, (i, &x)| n | (x as u32) << (16 - 8 * i));
        for i in 0..=c.len() {
            s.push(A[(n >> (18 - 6 * i) & 63) as usize] as char);
        }
    }
    s
}

pub(crate) fn b64(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0);
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };
        acc = (acc << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    (bits < 6 && acc & ((1 << bits) - 1) == 0).then_some(out)
}

/// Apply the same URL checks to configured endpoints and discovered JWKS URIs.
fn https_uri(url: &str) -> Result<hyper::Uri, String> {
    let uri: hyper::Uri = url.parse().map_err(|_| "invalid OIDC URL")?;
    let authority = uri.authority().ok_or("OIDC URL requires a host")?;
    let host = authority.host().trim_matches(['[', ']']);
    if !url.starts_with("https://")
        || url.contains('#')
        || authority.as_str().contains('@')
        || ServerName::try_from(host).is_err()
        || (authority.as_str() != authority.host() && !matches!(authority.port_u16(), Some(1..)))
    {
        return Err("expected an HTTPS OIDC URL without userinfo or fragment".into());
    }
    Ok(uri)
}

/// Minimal HTTPS GET for discovery and JWKS (HTTP/1.0, 1 MiB cap, 10s timeout).
async fn get(tls: &Arc<rustls::ClientConfig>, url: &str) -> Result<Value, String> {
    let uri = https_uri(url)?;
    let hostport = uri.authority().unwrap();
    let host = hostport.host().trim_matches(['[', ']']);
    let port = hostport.port_u16().unwrap_or(443);
    let name = ServerName::try_from(host.to_string()).map_err(|e| e.to_string())?;
    let path = uri.path_and_query().unwrap();
    let io = async {
        let tcp = tokio::net::TcpStream::connect((host, port)).await?;
        let mut s = tokio_rustls::TlsConnector::from(tls.clone()).connect(name, tcp).await?;
        // kube-apiserver serves its JWKS only as application/jwk-set+json.
        let req = format!(
            "GET {path} HTTP/1.0\r\nHost: {hostport}\r\n\
             Accept: application/json, application/jwk-set+json\r\n\r\n"
        );
        s.write_all(req.as_bytes()).await?;
        let mut buf = vec![];
        match s.take((1 << 20) + 1).read_to_end(&mut buf).await {
            Ok(_) => {}
            // An HTTP/1.0 peer that closes the TCP connection without a TLS
            // close_notify is common (many real-world issuers/proxies). rustls
            // returns UnexpectedEof only after flushing the buffered response into
            // `buf`, so the data is still valid — don't hard-fail.
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {}
            Err(e) => return Err(e),
        }
        if buf.len() > 1 << 20 {
            return Err(io::Error::other("OIDC response too large"));
        }
        Ok::<_, std::io::Error>(buf)
    };
    let buf = tokio::time::timeout(Duration::from_secs(10), io)
        .await
        .map_err(|_| format!("{url}: timeout"))?
        .map_err(|e| format!("{url}: {e}"))?;
    let end = buf.windows(4).position(|w| w == b"\r\n\r\n");
    let end = end.ok_or("bad http response")?;
    let status = String::from_utf8_lossy(&buf[..end]);
    if status.split(' ').nth(1) != Some("200") {
        return Err(format!("{url}: {}", status.lines().next().unwrap_or("")));
    }
    serde_json::from_slice(&buf[end + 4..]).map_err(|e| format!("{url}: {e}"))
}

pub mod authz {
    //! RBAC evaluator for TenonRole / TenonRoleBinding (pure, no I/O).

    use crate::api::Identity;
    use serde_json::{Map, Value};
    use std::collections::HashMap;
    use std::sync::Arc;

    const VERBS: &str =
        "* get list watch create update patch delete deletecollection use aggregate";
    const NON_EMPTY: &str = "entries must be non-empty strings";
    const WILDCARD: &str = "'*' is only allowed as a trailing wildcard";

    pub struct Request<'a> {
        pub verb: &'a str,
        pub api_group: &'a str,
        pub resource: &'a str,
        /// "" for cluster-scoped objects.
        pub namespace: &'a str,
        /// Object name; for create the new object's name; for list/watch the `metadata.name` field selector.
        pub name: Option<&'a str>,
        /// Equality requirements of the request label selector (list/watch/deletecollection).
        pub selector_eq: &'a [(String, String)],
        pub old: Option<&'a Value>,
        pub new: Option<&'a Value>,
    }

    #[derive(Debug, PartialEq)]
    pub struct Denied(pub String);

    struct Rule {
        groups: Vec<String>,
        resources: Vec<String>,
        verbs: Vec<String>,
        names: Vec<String>,
        namespaces: Vec<String>,
        sel: Vec<(String, String)>,
    }

    struct Role {
        rules: Vec<Rule>,
        /// Keys named by any label rule (protected for everyone).
        protected: Vec<String>,
        /// Keys this role may set.
        label_keys: Vec<String>,
    }

    type Bindings = HashMap<String, Vec<Arc<Role>>>;

    #[derive(Default)]
    pub struct Rbac {
        by_name: HashMap<String, Arc<Role>>,
        by_user: Bindings,
        by_group: Bindings,
        protected: Vec<String>,
    }

    fn strs(v: &Value, k: &str) -> Vec<String> {
        let a = v[k].as_array().into_iter().flatten();
        a.filter_map(|s| Some(s.as_str()?.to_string())).collect()
    }

    fn has(list: &[String], s: &str) -> bool {
        list.iter().any(|x| x == "*" || x == s)
    }

    /// Label-key pattern match: exact, or trailing "/*"-style prefix wildcard ("example.com/*").
    fn key_match(pat: &str, key: &str) -> bool {
        match pat.strip_suffix('*') {
            Some(p) => key.starts_with(p),
            None => pat == key,
        }
    }

    fn labels(o: Option<&Value>) -> Option<&Map<String, Value>> {
        o?.get("metadata")?.get("labels")?.as_object()
    }

    const CONTROLLER: &str = "mortise.tenon.io/controller";

    fn lease_label(key: &str) -> bool {
        key.starts_with("mr-") && key.ends_with(".tenon.io/keepalive")
    }

    pub(crate) fn reserved_lease(name: &str, o: Option<&Value>) -> bool {
        name.starts_with("mr-")
            || labels(o).is_some_and(|l| {
                l.keys().any(|k| k == CONTROLLER || k == "mortise.tenon.io/guest" || lease_label(k))
            })
    }

    /// The same key boundary applies to point reads, writes and watch deletions.
    pub(crate) fn lease_kind(prefix: &str, name: &str) -> Option<&'static str> {
        let suffix = name.strip_prefix(prefix)?;
        if let Some(n) = suffix.strip_prefix("shard.") {
            let i = n.parse::<u64>().ok()?;
            return (i < crate::obj::SHARDS && n == i.to_string()).then_some("shard");
        }
        (!suffix.contains('.') && crate::obj::valid_name(suffix)).then_some("member")
    }

    /// Runtime credentials carry a fixed capability, never a tenant role. Both
    /// sides of a patch must remain in the same group, including the static
    /// controller label used for cleanup. The script uses ordinary RBAC instead.
    pub(crate) fn runtime(id: &Identity, q: &Request) -> Result<Vec<(String, String)>, Denied> {
        let denied = || Denied("outside Mortise runtime grant".into());
        let mut parts = id.user.split(':');
        let (Some("mortise"), Some(uid), Some(vm), Some(controller), None) =
            (parts.next(), parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(denied());
        };
        if !q.namespace.is_empty() || !id.groups.is_empty() || uid.is_empty() || vm.is_empty() {
            return Err(denied());
        }
        match (q.api_group, q.resource, q.verb) {
            ("mortise.tenon.io", "controllers", "get")
                if q.name == Some(controller)
                    && q.old.is_some_and(|o| o["metadata"]["uid"] == uid) =>
            {
                return Ok(vec![]);
            }
            ("coordination.tenon.io", "keepalives", _) => (),
            _ => return Err(denied()),
        }
        let prefix = format!("mr-{uid}.");
        let label = format!("{prefix}tenon.io/keepalive");
        if matches!(q.verb, "list" | "watch") {
            let pair = q
                .selector_eq
                .iter()
                .find(|(k, v)| *k == label && matches!(v.as_str(), "member" | "shard"))
                .ok_or_else(denied)?;
            if q.name.is_some_and(|n| lease_kind(&prefix, n) != Some(&pair.1)) {
                return Err(denied());
            }
            return Ok(vec![pair.clone(), (CONTROLLER.into(), uid.into())]);
        }
        let name = q.name.ok_or_else(denied)?;
        let kind = lease_kind(&prefix, name).ok_or_else(denied)?;
        match (kind, q.verb) {
            (_, "get") | ("shard", "create" | "patch") => (),
            ("member", "create" | "patch" | "delete") if &name[prefix.len()..] == vm => (),
            _ => return Err(denied()),
        }
        if q.old.is_none() && q.new.is_none() {
            return Err(denied());
        }
        for o in [q.old, q.new].into_iter().flatten() {
            let labels = labels(Some(o)).ok_or_else(denied)?;
            if labels.get(CONTROLLER).and_then(Value::as_str) != Some(uid)
                || labels.get("mortise.tenon.io/guest").and_then(Value::as_str) != Some("true")
                || labels.get(&label).and_then(Value::as_str) != Some(kind)
                || labels.keys().any(|k| {
                    k != CONTROLLER
                        && k != "mortise.tenon.io/guest"
                        && *k != label
                        && k != crate::obj::SHARD_LABEL
                })
            {
                return Err(denied());
            }
        }
        if matches!(q.verb, "create" | "patch")
            && let Some(o) = q.new
        {
            // A claim may already be held by another replica, but a new
            // holder can only be this VM (or empty for release).
            let holder = &o["spec"]["holder"];
            let current = q.old.is_some_and(|old| old["spec"]["holder"] == *holder);
            if o["metadata"].get("finalizers").is_some()
                || o["metadata"].get("ownerReferences").is_some()
                || !holder.is_null()
                    && holder != vm
                    && !(kind == "shard" && (holder == "" || current))
            {
                return Err(denied());
            }
        }
        Ok(vec![])
    }

    fn parse_role(r: &Value) -> Role {
        let label_rules = || r["labelRules"].as_array().into_iter().flatten();
        let rules = r["rules"].as_array().into_iter().flatten();
        Role {
            rules: (rules.map(|x| Rule {
                groups: strs(x, "apiGroups"),
                resources: strs(x, "resources"),
                verbs: strs(x, "verbs"),
                names: strs(x, "resourceNames"),
                namespaces: strs(x, "namespaces"),
                sel: (x.pointer("/labelSelector/matchLabels").and_then(Value::as_object))
                    .into_iter()
                    .flatten()
                    .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_string())))
                    .collect(),
            }))
            .collect(),
            protected: label_rules().flat_map(|lr| strs(lr, "labelKeys")).collect(),
            label_keys: (label_rules().filter(|lr| has(&strs(lr, "verbs"), "set")))
                .flat_map(|lr| strs(lr, "labelKeys"))
                .collect(),
        }
    }

    /// `a` grants everything `b` does (conservative: one rule must cover the other whole).
    fn covers(a: &Rule, b: &Rule) -> bool {
        let all = |x: &[String], y: &[String]| y.iter().all(|s| has(x, s));
        let within = |x: &[String], y: &[String]| {
            x.is_empty() || (!y.is_empty() && y.iter().all(|s| x.contains(s)))
        };
        all(&a.groups, &b.groups)
            && all(&a.resources, &b.resources)
            && all(&a.verbs, &b.verbs)
            && within(&a.namespaces, &b.namespaces)
            && within(&a.names, &b.names)
            && a.sel.iter().all(|p| b.sel.contains(p))
    }

    impl Rbac {
        pub fn new(roles: &[Value], bindings: &[Value]) -> Rbac {
            let mut by_name: HashMap<String, Arc<Role>> = HashMap::new();
            let mut protected = Vec::new();
            for r in roles.iter().filter(|r| validate_role(r).is_ok()) {
                let role = parse_role(r);
                protected.extend(role.protected.iter().cloned());
                let name = r["metadata"]["name"].as_str().unwrap_or_default();
                by_name.insert(name.to_string(), Arc::new(role));
            }
            let mut by_user = Bindings::new();
            let mut by_group = Bindings::new();
            for b in bindings.iter().filter(|b| validate_binding(b).is_ok()) {
                let Some(role) = by_name.get(b["roleRef"]["name"].as_str().unwrap_or_default())
                else {
                    continue;
                };
                for s in b["subjects"].as_array().into_iter().flatten() {
                    let index = if s["kind"] == "User" { &mut by_user } else { &mut by_group };
                    let name = s["name"].as_str().unwrap_or_default();
                    index.entry(name.to_string()).or_default().push(role.clone());
                }
            }
            protected.sort();
            protected.dedup();
            Rbac { by_name, by_user, by_group, protected }
        }

        /// On success returns the label selector of the least restrictive granting rule (empty if
        /// unrestricted), so list/watch can scan an index the rule bounds.
        pub fn check(&self, id: &Identity, req: &Request) -> Result<Vec<(String, String)>, Denied> {
            self.check_with_roles(id, req, self)
        }

        /// The grant comes from the caller's authority, but a binding always names a
        /// role in the space receiving the write, including during tenant provisioning.
        pub fn check_with_roles(
            &self,
            id: &Identity,
            req: &Request,
            target: &Rbac,
        ) -> Result<Vec<(String, String)>, Denied> {
            let Some(roles) = self.roles(id) else {
                return Ok(vec![]);
            };
            let rules = || roles.clone().flat_map(|r| &r.rules);
            let grant = rules().filter(|r| rule_allows(r, req)).min_by_key(|r| r.sel.len());
            let deny = |what: String| Err(Denied(format!("user \"{}\" {what}", id.user)));
            let Some(grant) = grant else {
                let ns = match req.namespace {
                    "" => String::new(),
                    n => format!(" in namespace \"{n}\""),
                };
                let (v, r, g) = (req.verb, req.resource, req.api_group);
                return deny(format!("cannot {v} resource \"{r}\" in API group \"{g}\"{ns}"));
            };
            if !matches!(req.verb, "create" | "update" | "patch") {
                return Ok(grant.sel.clone());
            }
            let may_set =
                |k: &str| roles.clone().flat_map(|r| &r.label_keys).any(|p| key_match(p, k));
            let (o, n) = (labels(req.old), labels(req.new));
            for k in o.into_iter().chain(n).flat_map(|m| m.keys()) {
                if o.and_then(|m| m.get(k)) != n.and_then(|m| m.get(k))
                    && self.protected.iter().any(|p| key_match(p, k))
                    && !may_set(k)
                {
                    return deny(format!("cannot set protected label \"{k}\""));
                }
            }
            // Like kube-apiserver's RBAC escalation check: writing a role or binding requires already
            // holding every permission it grants (including label rights) in some single rule.
            let (Some(new), "tenon.io") = (req.new, req.api_group) else {
                return Ok(grant.sel.clone());
            };
            let role = match req.resource {
                "tenonroles" => Arc::new(parse_role(new)),
                "tenonrolebindings" => {
                    let name = new.pointer("/roleRef/name").and_then(Value::as_str);
                    match target.by_name.get(name.unwrap_or_default()) {
                        Some(r) => r.clone(),
                        None => return deny("cannot bind a role that does not exist".into()),
                    }
                }
                _ => return Ok(grant.sel.clone()),
            };
            if !role.rules.iter().all(|b| rules().any(|a| covers(a, b)))
                || !role.protected.iter().all(|k| may_set(k))
            {
                return deny("cannot grant permissions it does not hold (escalation)".into());
            }
            Ok(grant.sel.clone())
        }

        /// Whether any rule could allow `verb` on (group, resource, namespace) once the name and
        /// object are known: a cheap gate before a request body is read.
        pub fn may(
            &self,
            id: &Identity,
            verb: &str,
            group: &str,
            resource: &str,
            ns: &str,
        ) -> bool {
            self.roles(id).is_none_or(|roles| {
                roles.flat_map(|r| &r.rules).any(|r| matches_scope(r, verb, group, resource, ns))
            })
        }

        /// Whether any rule applies to `id` at all (system:masters always): the coarse gate for a
        /// request whose per-item authorization needs its body, so a caller with no permissions is
        /// refused before the body is read.
        pub fn has_any_rule(&self, id: &Identity) -> bool {
            self.roles(id).is_none_or(|mut roles| roles.any(|r| !r.rules.is_empty()))
        }

        /// Roles bound to `id`; None for system:masters (allowed everything).
        fn roles(&self, id: &Identity) -> Option<impl Iterator<Item = &Arc<Role>> + Clone> {
            if id.master() {
                return None;
            }
            let user = self.by_user.get(&id.user);
            let groups = id.groups.iter().filter_map(|g| self.by_group.get(g));
            Some(user.into_iter().chain(groups).flatten())
        }
    }

    /// Empty `list` means unrestricted (validation rejects empty-string entries).
    fn within(list: &[String], s: &str) -> bool {
        list.is_empty() || list.iter().any(|x| x == s)
    }

    fn matches_scope(r: &Rule, verb: &str, group: &str, resource: &str, ns: &str) -> bool {
        has(&r.verbs, verb)
            && has(&r.groups, group)
            && has(&r.resources, resource)
            && within(&r.namespaces, ns)
    }

    fn rule_allows(r: &Rule, q: &Request) -> bool {
        let sel_ok = || match q.verb {
            "list" | "watch" | "deletecollection" => {
                r.sel.iter().all(|p| q.selector_eq.contains(p))
            }
            _ => {
                (q.old.is_some() || q.new.is_some())
                    && [q.old, q.new].into_iter().flatten().all(|o| {
                        let l = labels(Some(o));
                        (r.sel.iter()).all(|(k, v)| {
                            l.and_then(|l| l.get(k)).and_then(Value::as_str) == Some(v)
                        })
                    })
            }
        };
        matches_scope(r, q.verb, q.api_group, q.resource, q.namespace)
            && (r.names.is_empty() || q.name.is_some_and(|n| within(&r.names, n)))
            && (r.sel.is_empty() || sel_ok())
    }

    /// `v[k]` must be a list (non-empty if `req`) of strings each satisfying `ok`.
    fn str_list(v: &Value, (k, req, ok, why): Check) -> Result<(), String> {
        match v.get(k) {
            None | Some(Value::Null) if !req => Ok(()),
            Some(Value::Array(a)) if !(req && a.is_empty()) => {
                match a.iter().find(|s| !s.as_str().is_some_and(ok)) {
                    Some(s) => Err(format!("{k}: {why}, got {s}")),
                    None => Ok(()),
                }
            }
            _ => Err(format!(
                "{k}: must be a{} list of strings",
                if req { " non-empty" } else { "" }
            )),
        }
    }

    type Check = (&'static str, bool, fn(&str) -> bool, &'static str);
    #[rustfmt::skip]
const RULE: &[Check] = &[
    ("apiGroups", true, |_| true, "entries must be strings"),
    ("resources", true, |s| !s.is_empty(), NON_EMPTY),
    ("resourceNames", false, |s| !s.is_empty(), NON_EMPTY),
    ("namespaces", false, |s| !s.is_empty(), NON_EMPTY),
    ("verbs", true, |v| VERBS.split(' ').any(|x| x == v), "unknown verb"),
];
    #[rustfmt::skip]
const LABEL_RULE: &[Check] = &[
    ("labelKeys", true, |k| k.find('*').is_none_or(|p| p == k.len() - 1), WILDCARD),
    ("verbs", true, |v| v == "set" || v == "*", "only \"set\" is supported"),
];

    fn name_ok(v: &Value, p: &str) -> Result<(), String> {
        match v.pointer(p).and_then(Value::as_str) {
            Some(n) if !n.is_empty() => Ok(()),
            _ => Err(format!("{} is required", p[1..].replace('/', "."))),
        }
    }

    pub fn validate_role(v: &Value) -> Result<(), String> {
        name_ok(v, "/metadata/name")?;
        let rules = v.get("rules").and_then(Value::as_array).ok_or("rules: must be a list")?;
        if v.get("labelRules").is_some_and(|l| !l.is_array() && !l.is_null()) {
            return Err("labelRules: must be a list".into());
        }
        let label_rules = v["labelRules"].as_array().map_or(&[][..], |a| a);
        for (sec, items, checks) in
            [("rules", &rules[..], RULE), ("labelRules", label_rules, LABEL_RULE)]
        {
            for (i, r) in items.iter().enumerate() {
                for &c in checks {
                    str_list(r, c).map_err(|m| format!("{sec}[{i}].{m}"))?;
                }
                let sel_ok = |s: &Value| {
                    s.as_object().is_some_and(|o| o.keys().all(|k| k == "matchLabels"))
                        && (s["matchLabels"].as_object())
                            .is_some_and(|m| !m.is_empty() && m.values().all(Value::is_string))
                };
                if sec == "rules" && r.get("labelSelector").is_some_and(|s| !sel_ok(s)) {
                    return Err(format!(
                        "{sec}[{i}].labelSelector: only non-empty matchLabels with string values is supported"
                    ));
                }
            }
        }
        Ok(())
    }

    pub fn validate_binding(v: &Value) -> Result<(), String> {
        name_ok(v, "/metadata/name")?;
        name_ok(v, "/roleRef/name")?;
        let subs = v
            .get("subjects")
            .and_then(Value::as_array)
            .filter(|a| !a.is_empty())
            .ok_or("subjects: must be a non-empty list")?;
        for s in subs {
            if !matches!(s["kind"].as_str(), Some("User" | "Group"))
                || s["name"].as_str().is_none_or(str::is_empty)
            {
                return Err("subjects: each needs kind User|Group and a non-empty name".into());
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "../tests/unit/authn.rs"]
mod tests;
