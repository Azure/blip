//! Stateless workload JWTs. Only the active key needs private material.
use crate::authn::{enc, load_key};
use crate::error::ApiError;
use ring::digest::{SHA256, digest};
use ring::rand::SystemRandom;
use ring::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair,
    UnparsedPublicKey,
};
use serde_json::{Value, json};
use std::error::Error;

pub struct Issuer {
    url: String,
    key: EcdsaKeyPair,
    header: String,
    pub(crate) discovery: Value,
    pub(crate) jwks: Value,
}

#[derive(serde::Serialize)]
pub(crate) struct Workload<'a> {
    #[serde(rename = "tenantUID")]
    pub tenant: &'a str,
    pub uid: &'a str,
    pub namespace: &'a str,
    pub name: &'a str,
    pub node: &'a str,
}

fn jwk(point: &[u8]) -> Value {
    json!({"kty":"EC", "crv":"P-256", "use":"sig", "alg":"ES256",
        "kid":enc(digest(&SHA256,point).as_ref()), "x":enc(&point[1..33]), "y":enc(&point[33..])})
}

impl Issuer {
    pub fn load(url: String, path: &str, extra: &[String]) -> Result<Self, Box<dyn Error>> {
        let uri = url.parse::<hyper::Uri>()?;
        if uri.scheme_str() != Some("https")
            || uri.host().is_none()
            || uri.path() != "/"
            || uri.query().is_some()
        {
            return Err("--workload-issuer must be an HTTPS origin".into());
        }
        let key = EcdsaKeyPair::from_pkcs8(
            &ECDSA_P256_SHA256_FIXED_SIGNING,
            load_key(path)?.secret_der(),
            &SystemRandom::new(),
        )
        .map_err(|_| "expected a P-256 PKCS#8 signing key")?;
        let mut keys = vec![jwk(key.public_key().as_ref())];
        let header = json!({"typ":"JWT","alg":"ES256","kid":keys[0]["kid"]});
        for path in extra {
            // DER SubjectPublicKeyInfo for id-ecPublicKey, prime256v1, uncompressed point.
            let der = std::fs::read(path)?;
            let prefix = b"\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00";
            let point = der
                .strip_prefix(prefix)
                .filter(|p| p.len() == 65 && p[0] == 4)
                .ok_or("expected a P-256 DER public key")?;
            keys.push(jwk(point));
        }
        let jwks_uri = format!("{}/openid/v1/jwks", url.trim_end_matches('/'));
        let discovery = json!({"issuer":url,"jwks_uri":jwks_uri,"response_types_supported":["id_token"],
            "subject_types_supported":["public"],"id_token_signing_alg_values_supported":["ES256"]});
        Ok(Self {
            url,
            key,
            header: enc(header.to_string().as_bytes()),
            discovery,
            jwks: json!({"keys":keys}),
        })
    }

    pub(crate) fn sign(&self, vm: Workload<'_>, audience: &str) -> Result<Value, ApiError> {
        self.issue(vm, audience, None)
    }

    pub(crate) fn issue(
        &self,
        vm: Workload<'_>,
        audience: &str,
        assignment: Option<Value>,
    ) -> Result<Value, ApiError> {
        let subject = match vm.tenant {
            "" => format!("platform/virtualmachines/{}", vm.uid),
            uid => format!("tenant/{uid}/virtualmachines/{}", vm.uid),
        };
        let now = rustls::pki_types::UnixTime::now().as_secs();
        let exp = now + if assignment.is_some() { 180 } else { 900 };
        let mut claims = json!({"iss":self.url,"sub":subject,"aud":audience,"iat":now,"exp":exp,
            "tenon":vm});
        let prefix = if let Some(binding) = assignment {
            claims["mortise"] = binding;
            "mr1."
        } else {
            ""
        };
        let msg = format!("{}.{}", self.header, enc(claims.to_string().as_bytes()));
        let sig = self
            .key
            .sign(&SystemRandom::new(), msg.as_bytes())
            .map_err(|_| ApiError::internal("workload signing failed"))?;
        let token = format!("{prefix}{msg}.{}", enc(sig.as_ref()));
        Ok(json!({"token":token,"expirationTimestamp":crate::obj::rfc3339(exp)}))
    }

    // Only this cluster's active signing key. In particular, an ordinary workload
    // JWT with a caller-selected audience is never a Controller credential.
    pub(crate) fn guest(&self, token: &str) -> Option<Value> {
        let jwt = token.strip_prefix("mr1.")?;
        let (msg, sig) = jwt.rsplit_once('.')?;
        let (header, payload) = msg.split_once('.')?;
        if header != self.header {
            return None;
        }
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, self.key.public_key().as_ref())
            .verify(msg.as_bytes(), &crate::authn::b64(sig)?)
            .ok()?;
        let claims: Value = serde_json::from_slice(&crate::authn::b64(payload)?).ok()?;
        let now = rustls::pki_types::UnixTime::now().as_secs();
        (claims["iss"] == self.url
            && claims["mortise"].is_object()
            && claims["exp"].as_u64()? > now)
            .then_some(claims)
    }
}
