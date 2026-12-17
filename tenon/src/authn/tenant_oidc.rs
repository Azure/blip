//! Tenant-local trust. Only an incoming token can cause discovery, and only
//! against endpoints selected by a live platform registration.

use super::{Oidc, OidcFlags, Reserved, Tenant, Verified, audience, parse_jwt, proxy, store};
use hyper::{HeaderMap, header::AUTHORIZATION};
use rustls::pki_types::{CertificateDer, UnixTime};
use serde_json::Value;
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, Semaphore};

static FETCHES: Semaphore = Semaphore::const_new(32);
static PUBLIC_ROOTS: LazyLock<Arc<rustls::RootCertStore>> =
    LazyLock::new(|| Arc::new(webpki_roots::TLS_SERVER_ROOTS.iter().cloned().collect()));

pub(crate) struct TenantIssuer {
    verifier: Oidc,
    roots: Vec<CertificateDer<'static>>,
    refresh: Mutex<Refresh>,
}

#[derive(Default)]
struct Refresh {
    attempted: Option<Instant>,
    loaded: Option<Instant>,
}

impl TenantIssuer {
    pub(super) fn parse(spec: &Value, old: &[Arc<Self>]) -> Result<Vec<Arc<Self>>, String> {
        let Some(config) = spec.get("oidc") else { return Ok(vec![]) };
        let entries = config
            .as_array()
            .filter(|a| a.len() <= 8)
            .ok_or("spec.oidc must be an array of at most 8 issuers")?;
        let mut issuers: Vec<Arc<Self>> = Vec::new();
        for entry in entries {
            for name in entry.as_object().ok_or("spec.oidc[] must be an object")?.keys() {
                if !matches!(
                    name.as_str(),
                    "issuerURL"
                        | "clientID"
                        | "usernameClaim"
                        | "groupsClaim"
                        | "prefix"
                        | "caBundle"
                        | "discoveryURL"
                ) {
                    return Err(format!("unknown spec.oidc[].{name}"));
                }
            }
            let field = |key: &str| {
                entry
                    .get(key)
                    .map(|v| {
                        v.as_str()
                            .filter(|s| !s.trim().is_empty())
                            .map(str::to_owned)
                            .ok_or_else(|| format!("invalid spec.oidc[].{key}"))
                    })
                    .transpose()
            };
            let issuer = field("issuerURL")?.ok_or("spec.oidc[].issuerURL is required")?;
            let prefix = match field("prefix")? {
                Some(p)
                    if p.len() <= 63
                        && p.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)) =>
                {
                    format!("oidc:{p}:")
                }
                None if entries.len() == 1 => "oidc:".into(),
                _ => return Err("use a distinct spec.oidc[].prefix for each issuer".into()),
            };
            if issuers
                .iter()
                .any(|o| o.verifier.f.issuer == issuer || o.verifier.f.groups_prefix == prefix)
            {
                return Err("spec.oidc requires unique issuer URLs and prefixes".into());
            }
            let f = OidcFlags {
                issuer,
                client_id: field("clientID")?.ok_or("spec.oidc[].clientID is required")?,
                username_claim: field("usernameClaim")?,
                username_prefix: Some(prefix.clone()),
                groups_claim: field("groupsClaim")?,
                groups_prefix: prefix,
                discovery_url: field("discoveryURL")?,
                ca_file: None,
            };
            let roots = match field("caBundle")? {
                Some(pem) => proxy::certificates(&pem)?,
                None => vec![],
            };
            if let Some(prior) = old.iter().find(|o| o.verifier.f == f && o.roots == roots) {
                issuers.push(prior.clone());
                continue;
            }
            let trust =
                if roots.is_empty() { PUBLIC_ROOTS.clone() } else { Arc::new(store(&roots)?) };
            issuers.push(Arc::new(Self {
                verifier: Oidc::new(f, trust)?,
                roots,
                refresh: Mutex::default(),
            }));
        }
        Ok(issuers)
    }

    pub(super) fn matches(&self, issuer: &str, client: &str) -> bool {
        self.verifier.f.issuer == issuer && self.verifier.f.client_id == client
    }

    /// Coalesce concurrent cold starts. Refresh on key rotation or after five
    /// minutes of use. Idle and removed registrations need no background tasks.
    async fn ensure_keys(&self, kid: Option<&str>) -> Option<()> {
        let mut state = self.refresh.lock().await;
        let fresh = state.loaded.is_some_and(|t| t.elapsed() < Duration::from_secs(300));
        if fresh
            && kid.is_none_or(|id| {
                self.verifier.keys.lock().unwrap().iter().any(|(k, _)| k.as_deref() == Some(id))
            })
        {
            return Some(());
        }
        if state.attempted.is_some_and(|t| t.elapsed() < Duration::from_secs(10)) {
            return None;
        }
        let _permit = FETCHES.try_acquire().ok()?;
        state.attempted = Some(Instant::now());
        if let Err(e) = self.verifier.fetch().await {
            eprintln!("tenon: tenant OIDC refresh: {e}");
            return None;
        }
        state.loaded = Some(Instant::now());
        Some(())
    }
}

impl Tenant {
    pub(crate) async fn bearer(
        &self,
        headers: &HeaderMap,
        reserved: Option<&Reserved>,
    ) -> Option<(Arc<TenantIssuer>, Verified)> {
        if self.oidc.is_empty() {
            return None;
        }
        let mut values = headers.get_all(AUTHORIZATION).iter();
        let (scheme, token) = values.next()?.to_str().ok()?.split_once(' ')?;
        if values.next().is_some()
            || !scheme.eq_ignore_ascii_case("bearer")
            || token.len() > 16 << 10
        {
            return None;
        }
        let token = token.trim();
        let (hdr, claims, sig) = parse_jwt(token).ok()?;
        // Unverified claims only select a local verifier. Never use an endpoint
        // from the token, and never accept a token intended for the peer mesh.
        let issuer = claims["iss"].as_str()?;
        let o = self.oidc.iter().find(|o| o.verifier.f.issuer == issuer)?;
        if !matches!(hdr["alg"].as_str(), Some("ES256" | "RS256"))
            || !audience(&claims, &o.verifier.f.client_id)
            || reserved
                .and_then(|r| r.peer_oidc.as_ref())
                .is_some_and(|(iss, client)| issuer == iss && audience(&claims, client))
        {
            return None;
        }
        o.ensure_keys(hdr["kid"].as_str()).await?;
        let id =
            o.verifier.verify_parsed(token, UnixTime::now().as_secs(), &hdr, &claims, &sig).ok()?;
        Some((o.clone(), id))
    }
}
