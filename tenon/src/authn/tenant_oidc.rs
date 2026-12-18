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

/// Registration validation borrows the strings and checks any supplied roots.
/// TLS clients, key caches and refresh state belong only to published issuers.
#[derive(Default)]
pub(super) struct IssuerConfig<'a> {
    pub(super) issuer: &'a str,
    pub(super) client_id: &'a str,
    username_claim: Option<&'a str>,
    groups_claim: Option<&'a str>,
    prefix: Option<&'a str>,
    discovery_url: Option<&'a str>,
    ca: Option<(Vec<CertificateDer<'static>>, rustls::RootCertStore)>,
}

impl<'a> IssuerConfig<'a> {
    pub(super) fn parse(spec: &'a Value) -> Result<Vec<Self>, String> {
        let Some(config) = spec.get("oidc") else { return Ok(vec![]) };
        let entries = config
            .as_array()
            .filter(|a| a.len() <= 8)
            .ok_or("spec.oidc must be an array of at most 8 issuers")?;
        let mut issuers = Vec::<Self>::with_capacity(entries.len());
        for entry in entries {
            let mut c = Self::default();
            for (name, v) in entry.as_object().ok_or("spec.oidc[] must be an object")? {
                let value = v
                    .as_str()
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| format!("invalid spec.oidc[].{name}"))?;
                match name.as_str() {
                    "issuerURL" => c.issuer = value,
                    "clientID" => c.client_id = value,
                    "usernameClaim" => c.username_claim = Some(value),
                    "groupsClaim" => c.groups_claim = Some(value),
                    "prefix" => c.prefix = Some(value),
                    "discoveryURL" => c.discovery_url = Some(value),
                    "caBundle" => {
                        let roots = proxy::certificates(value)?;
                        let trust = store(&roots)?;
                        c.ca = Some((roots, trust));
                    }
                    _ => return Err(format!("unknown spec.oidc[].{name}")),
                }
            }
            if c.issuer.is_empty() {
                return Err("spec.oidc[].issuerURL is required".into());
            }
            if c.client_id.is_empty() {
                return Err("spec.oidc[].clientID is required".into());
            }
            Oidc::validate(c.issuer, c.client_id, c.discovery_url)?;
            let valid_prefix = c.prefix.map_or(entries.len() == 1, |p| {
                p.len() <= 63 && p.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            });
            if !valid_prefix {
                return Err("use a distinct spec.oidc[].prefix for each issuer".into());
            }
            if issuers.iter().any(|o| o.issuer == c.issuer || o.prefix == c.prefix) {
                return Err("spec.oidc requires unique issuer URLs and prefixes".into());
            }
            issuers.push(c);
        }
        Ok(issuers)
    }

    pub(super) fn publish(self, old: &[Arc<TenantIssuer>]) -> Result<Arc<TenantIssuer>, String> {
        let prefix = self.prefix.map_or_else(|| "oidc:".into(), |p| format!("oidc:{p}:"));
        let f = OidcFlags {
            issuer: self.issuer.into(),
            client_id: self.client_id.into(),
            username_claim: self.username_claim.map(str::to_owned),
            username_prefix: Some(prefix.clone()),
            groups_claim: self.groups_claim.map(str::to_owned),
            groups_prefix: prefix,
            discovery_url: self.discovery_url.map(str::to_owned),
            ca_file: None,
        };
        let (roots, trust) = self.ca.unzip();
        let roots = roots.unwrap_or_default();
        if let Some(prior) = old.iter().find(|o| o.verifier.f == f && o.roots == roots) {
            return Ok(prior.clone());
        }
        let trust = trust.map_or_else(|| PUBLIC_ROOTS.clone(), Arc::new);
        Ok(Arc::new(TenantIssuer {
            verifier: Oidc::from_validated(f, trust)?,
            roots,
            refresh: Mutex::default(),
        }))
    }
}

impl TenantIssuer {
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
        reserved: &Reserved,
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
                .peer_oidc
                .as_ref()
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
