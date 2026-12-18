use super::*;
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair, RsaKeyPair};
use serde_json::json;

impl Oidc {
    fn verify(&self, token: &str, now: u64) -> Result<Identity, String> {
        Ok(self.verified(token, now)?.identity)
    }
}

const RSA_PKCS8: &[&str] = &[
    "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCq5nl6sZHZ7l82vUEU192YB9fTllACXmTgLuWbBU",
    "2o1mSAxfsKcYGSwcuIDUn8txRW4JD6YXSrTfVx99jITsMoPvkdF8jlocYHJh3X4faCfYqbgDXhCYU36DMUHqeaUhKk",
    "jTtsk42qjZBkvWkFqoxcEQMJ82jTTXJ9teTcj3eNS2G2O4KXOZxcPYBRoC3qUksff3GEkdy0r5acD_Hr3Qi26w4446",
    "-SAofvZbgEEA3lv-RBJuqhurHcEONaDnUcAIDnp_ANzJb779ivEkgq97XcFNNJps4O8PTCnHlIQMEdx7htosudCjCa",
    "rhQaxw3SW2RxderF7t3x7ZPivjUYl0-fAgMBAAECggEAAuFUfcldVGdsil8hKClFLkk_jWzUl12g5JhVvUmXF_fZBM",
    "SRaQklrmP-uqHCs_Qf7yDkwJuA3Fw5fTy4lhOhvV1mVGOwupIB5N_zE87WmTdlbR55ifvfl2Qd7EJh_7tPXh-VN0y7",
    "T_sHynLYwMQxjmGpA_NquljtS4oTu9XdJW_vPNt8PUPy2wtBWORCvexChfFlGkvqJgYdKYCdroiLcJkFOGDhpcLo5k",
    "esMDqz-U1hgME8euGoC-2TeRq4mNA2ZVqwzYdqS2khLZlzD1qjP-_uns4XrbzHIX9MtxdZO-bCTBPUzB5hIKGKexU_",
    "9RE-3SkdWCQZ6-K86ewJ3PjXQQKBgQDZlm5oYFtEaI4iQYapkq6N0WAKJATxIwN5vf1c8AlLtiuP0VmbRxmMOG3Sqt",
    "fCipg68DMbpnCPaH9evLQvAoStWTQyLxe3ifMVBaa-Dm6TprTWZNCiGJJCa2c8G1vyFBrYNnnQyT7j6jongt2GesKU",
    "0GvqGKPI_DM5qSfmccgUwQKBgQDJEhMTyEQusmnb4oeybH_Tgkq8ZUxEPSDFOl9CFouLmdjqb9wfgDS8283zgoBySz",
    "Ii-AJ42S-6epv4lAlWFZZut5Kl1HUsqwXIeeA0DROY-lhTaI2-miHE72MU_KtAjTYorzEe_xiKdLsN8Nyn1Wfr7Yf5",
    "M2PeJatVUg0HJTKcXwKBgCNlMj6udgpRy9VMvYA2SUjup2Xe6CLl5DnYqy-EKK71Sm7RynbVARXrVAoyGnkeHJdx3Y",
    "6A68yYXifmIJWJHlYorbIAMSZ9PVrNGYvPQzOnqcE6kynbP2eomxmPBc0Ccj971SMeqalfv-gPhMPMknyszvE84t_e",
    "DuMxXjlBhx_BAoGAGd3gZGgcFWHQaoAu8s4wd5ZIZQonEJRIlfbXcFoUI6ZsGGTBja_hmPYx_YSpX4q67XK4ZrGSCU",
    "xiqkzpEpD-ZEnrbLfzRwbNXKgJJskT31c9a6WErqOHep1NQtLqeQhxkjRPfmxUzOMNeVKmIFU85EYPewiYbWitLPG8",
    "SVIIu8MCgYEAlBxNJX3zJQKY3X_KfeEZ4Yr7BZ1Ez9X1CIQhhjEEBgQWcy_jKysh-R8ZB_y77eUuJz1ejXERDpg7PY",
    "Gf1u85RFCFCgTautCzW_CBD8ZNev_4XXOscyqyIb13koD8d5IYGWiSJqL6ZxIc7UK6aF672VCVpPh0kEEZmpjbB3Vu",
    "0eg",
];
const ISS: &str = "https://issuer.example";
const NOW: u64 = 1_700_000_000;

struct Keys {
    ec: EcdsaKeyPair,
    rsa: RsaKeyPair,
}

fn setup(f: OidcFlags) -> (Oidc, Keys) {
    let rng = SystemRandom::new();
    let alg = &signature::ECDSA_P256_SHA256_FIXED_SIGNING;
    let pk = EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
    let ec = EcdsaKeyPair::from_pkcs8(alg, pk.as_ref(), &rng).unwrap();
    let rsa = RsaKeyPair::from_pkcs8(&b64(&RSA_PKCS8.concat()).unwrap()).unwrap();
    let RsaPublicKeyComponents { n, e } = RsaPublicKeyComponents::<Vec<u8>>::from(rsa.public());
    let keys = vec![
        (Some("ec".into()), Key::Es(ec.public_key().as_ref().to_vec())),
        (Some("rs".into()), Key::Rs(n, e)),
    ];
    let o = Oidc::new(f, RootCertStore::empty()).unwrap();
    *o.keys.lock().unwrap() = Arc::new(keys);
    (o, Keys { ec, rsa })
}

fn flags() -> OidcFlags {
    OidcFlags { issuer: ISS.into(), client_id: "tenon".into(), ..Default::default() }
}

fn claims() -> Value {
    json!({"iss": ISS, "aud": "tenon", "sub": "alice", "exp": NOW + 60, "iat": NOW, "nbf": NOW})
}

fn sign_rs(k: &RsaKeyPair, hdr: Value, c: &Value) -> String {
    let msg = format!("{}.{}", enc(hdr.to_string().as_bytes()), enc(c.to_string().as_bytes()));
    let mut sig = vec![0; k.public().modulus_len()];
    k.sign(&signature::RSA_PKCS1_SHA256, &SystemRandom::new(), msg.as_bytes(), &mut sig).unwrap();
    format!("{msg}.{}", enc(&sig))
}

fn sign_es(k: &EcdsaKeyPair, hdr: Value, c: &Value) -> String {
    let msg = format!("{}.{}", enc(hdr.to_string().as_bytes()), enc(c.to_string().as_bytes()));
    let sig = k.sign(&SystemRandom::new(), msg.as_bytes()).unwrap();
    format!("{msg}.{}", enc(sig.as_ref()))
}

fn es(o: &Oidc, k: &Keys, c: Value) -> Result<Identity, String> {
    o.verify(&sign_es(&k.ec, json!({"alg": "ES256", "kid": "ec"}), &c), NOW)
}

#[test]
fn jwt_base64_requires_canonical_unpadded_url_encoding() {
    assert_eq!(enc(&[0xfb, 0xff]), "-_8");
    assert_eq!(b64("-_8").unwrap(), [0xfb, 0xff]);
    // Standard alphabet, padding, whitespace, impossible length and nonzero spare bits.
    for s in ["+/8", "-_8=", "AA==", "AA\n", "A", "AB", "-_9"] {
        assert!(b64(s).is_none(), "{s:?}");
    }
}

#[test]
fn ca_files_and_store_are_validated() {
    let path = std::env::temp_dir().join(format!("tenon-authn-{}.pem", std::process::id()));
    std::fs::write(&path, "").unwrap();
    assert!(load_roots(path.to_str().unwrap()).is_err(), "empty CA");
    std::fs::write(&path, "not a certificate\n").unwrap();
    assert!(load_roots(path.to_str().unwrap()).is_err(), "bad CA");
    let _ = std::fs::remove_file(&path);
    assert!(store(&[CertificateDer::from(vec![0, 1, 2])]).is_err(), "unparsable CA");
}

#[test]
fn bearer_tokens_go_to_their_issuer() {
    let (a, ka) = setup(flags());
    let other = "https://other.example";
    let (b, kb) = setup(OidcFlags { issuer: other.into(), ..flags() });
    let mut c = claims();
    c["iss"] = json!(other);
    assert_eq!(es(&b, &kb, c.clone()).unwrap().user, format!("{other}#alice"));
    assert!(es(&b, &ka, c.clone()).is_err(), "signed by another issuer's key");
    assert!(es(&a, &ka, c).is_err(), "signed by the right key with the wrong issuer");
}

#[test]
fn entra_object_ids_are_local_to_the_issuing_directory() {
    let tid = "eaf05867-7f02-4a76-81b4-356627030a19";
    let oid = "551f3218-7554-4232-b72b-9012f61bd962";
    let issuer = format!("https://login.microsoftonline.com/{tid}/v2.0");
    let template = "https://login.microsoftonline.com/{tenantid}/v2.0";
    assert!(key_issuer_matches(&issuer, &json!({"issuer":template})));
    assert!(key_issuer_matches(&issuer, &json!({"issuer":issuer})));
    assert!(!key_issuer_matches(&issuer, &json!({"issuer":issuer.replace(tid,oid)})));
    let (o, k) = setup(OidcFlags {
        issuer: issuer.clone(),
        username_claim: Some("oid".into()),
        username_prefix: Some(format!("oidc:entra-{tid}:")),
        ..flags()
    });
    let c = json!({"iss":issuer, "tid":tid, "aud":"tenon", "oid":oid, "exp":NOW+60,
                   "sub":"pairwise", "groups":["system:masters"]});
    let verify = |c| o.verify(&sign_rs(&k.rsa, json!({"alg":"RS256"}), &c), NOW);
    let id = verify(c.clone()).unwrap();
    assert_eq!(id.user, format!("oidc:entra-{tid}:{oid}"));
    assert!(id.groups.is_empty());
    for (field, value) in [("tid", oid), ("iss", ISS), ("aud", "other"), ("oid", "")] {
        let mut bad = c.clone();
        bad[field] = json!(value);
        assert!(verify(bad).is_err(), "{field}");
    }
}

#[test]
fn cert_not_after_parses_validity() {
    fn tlv(tag: u8, v: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        match v.len() {
            n if n < 128 => out.push(n as u8),
            n if n <= u8::MAX as usize => out.extend_from_slice(&[0x81, n as u8]),
            n => out.extend_from_slice(&[0x82, (n >> 8) as u8, n as u8]),
        }
        out.extend_from_slice(v);
        out
    }
    // Certificate -> TBSCertificate -> validity, with both Time choices.
    let cert = |tag: u8, time: &[u8]| {
        let validity = tlv(0x30, &[tlv(0x17, b"240101000000Z"), tlv(tag, time)].concat());
        let tbs = tlv(
            0x30,
            &[
                tlv(0xa0, &tlv(0x02, &[2])),
                tlv(0x02, &[1]),
                tlv(0x30, &[]),
                tlv(0x30, &[]),
                validity,
                tlv(0x30, &[]),
                tlv(0x30, &[]),
            ]
            .concat(),
        );
        tlv(0x30, &[tbs, tlv(0x30, &[]), tlv(0x03, &[0])].concat())
    };
    assert_eq!(not_after(&cert(0x17, b"490101000000Z")), Some(2493072000));
    assert_eq!(not_after(&cert(0x18, b"20500101000000Z")), Some(2524608000));
    assert_eq!(not_after(&cert(0x17, b"500101000000Z")), None, "1950");
    assert_eq!(not_after(&cert(0x17, b"490101000000")), None, "no Z");
    assert_eq!(not_after(&cert(0x18, b"20501301000000Z")), None, "month");
    assert_eq!(not_after(&[0x30, 0]), None);
}

#[test]
fn validate_oidc_endpoints_before_fetch() {
    for issuer in [
        "http://example.com",
        "https://",
        "https://alice@host/path",
        "https://host:65536",
        "https://host/a?b",
        "https://host/#x",
        "https://host/\r\n",
    ] {
        let f = OidcFlags { issuer: issuer.into(), ..flags() };
        assert!(Oidc::new(f, RootCertStore::empty()).is_err(), "{issuer}");
    }
    let f = OidcFlags { discovery_url: Some("http://issuer".into()), ..flags() };
    assert!(Oidc::new(f, RootCertStore::empty()).is_err());
    assert!(https_uri("https://[::1]:8443/path?keys=1").is_ok());
}

#[test]
fn oidc_start_only_when_fully_configured() {
    assert!(Oidc::new(OidcFlags::default(), RootCertStore::empty()).is_err());
    let issuer_only = OidcFlags { issuer: ISS.into(), ..Default::default() };
    assert!(Oidc::new(issuer_only, RootCertStore::empty()).is_err());
    assert!(Oidc::start_peer(&flags()).is_err());
}

#[test]
fn valid_tokens() {
    let (o, k) = setup(flags());
    let id = es(&o, &k, claims()).unwrap();
    assert_eq!(id.user, format!("{ISS}#alice"));
    let t = sign_rs(&k.rsa, json!({"alg": "RS256", "kid": "rs"}), &claims());
    assert_eq!(o.verify(&t, NOW).unwrap().user, format!("{ISS}#alice"));
    let t = sign_rs(&k.rsa, json!({"alg": "RS256"}), &claims());
    assert!(o.verify(&t, NOW).is_ok(), "no kid tries all keys");
    let mut c = claims();
    c["aud"] = json!(["x", "tenon"]);
    assert!(es(&o, &k, c).is_ok());
}

#[tokio::test]
async fn peer_reconnect_reloads_an_expiring_projection() {
    let (oidc, k) = setup(flags());
    let path = std::env::temp_dir().join(format!("tenon-projected-{}", std::process::id()));
    let sign = |exp| {
        let mut c = claims();
        c["exp"] = json!(exp);
        sign_es(&k.ec, json!({"alg":"ES256"}), &c)
    };
    let now = rustls::pki_types::UnixTime::now().as_secs();
    std::fs::write(&path, sign(now + 3)).unwrap();
    let peer = crate::net::Jwt {
        oidc: Arc::new(oidc),
        token: tenon_client::Token::load(path.to_str().unwrap(), &[]).unwrap().unwrap(),
        allow: vec![],
    };
    let rotated = sign(now + 3600);
    std::fs::write(&path, &rotated).unwrap();
    assert_eq!(&*peer.credential().await.unwrap(), rotated);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn peer_role_and_ordinal_are_bound_to_the_signed_identity() {
    use crate::net::{Jwt, PeerId, Role::*};
    let (oidc, k) = setup(OidcFlags {
        client_id: "peer".into(),
        username_claim: Some("oid".into()),
        username_prefix: Some("entra:".into()),
        ..flags()
    });
    let peer = Jwt {
        oidc: Arc::new(oidc),
        token: tenon_client::Token::load("unused", &[]).unwrap().unwrap(),
        allow: vec![
            (Node, PeerId::Ordinal(2), "entra:machine".into()),
            (Coordinator, PeerId::Exact(3), "entra:machine".into()),
        ],
    };
    let verify = |aud: &str, oid: &str| {
        let claims = json!({"iss":ISS,"oid":oid,"exp":NOW+60,"aud":[aud]});
        peer.oidc.verified(&sign_es(&k.ec, json!({"alg":"ES256"}), &claims), NOW)
    };
    assert!(verify("tenon", "machine").is_err());
    assert!(!peer.allows(&verify("peer", "other").unwrap(), Node, 1002));
    let vm = verify("peer", "machine").unwrap();
    assert!(peer.allows(&vm, Coordinator, 3));
    assert!(!peer.allows(&vm, Coordinator, 1002));
    assert!(!peer.allows(&vm, Node, 3));
    assert!(peer.allows(&vm, Node, 3002));
    assert!(!peer.allows(&vm, Node, 2));
    assert!(!peer.allows(&vm, Node, 1001));
}

#[test]
fn verified_tokens_are_cached_briefly_and_never_past_exp() {
    let (o, k) = setup(flags());
    let t = sign_es(&k.ec, json!({"alg": "ES256", "kid": "ec"}), &claims());
    assert!(o.verify(&t, NOW).is_ok());
    *o.keys.lock().unwrap() = Arc::new(vec![]);
    assert!(o.verify(&t, NOW + 9).is_ok(), "served from the cache");
    assert!(o.verify(&t, NOW + 10).is_err(), "re-verified after SEEN_FOR");
    let mut c = claims();
    c["exp"] = json!(NOW + 2);
    let (o, k) = setup(flags());
    let t = sign_es(&k.ec, json!({"alg": "ES256", "kid": "ec"}), &c);
    assert!(o.verify(&t, NOW + 1).is_ok());
    assert_eq!(o.verify(&t, NOW + 2).unwrap_err(), "token expired");
}

#[test]
fn rejected_claims() {
    let (o, k) = setup(flags());
    let bad = |key: &str, v: Value| {
        let mut c = claims();
        c[key] = v;
        es(&o, &k, c).unwrap_err()
    };
    assert_eq!(bad("iss", json!("https://evil")), "wrong issuer");
    assert_eq!(bad("aud", json!("other")), "wrong audience");
    assert_eq!(bad("aud", json!(["a", "b"])), "wrong audience");
    assert_eq!(bad("exp", json!(NOW)), "token expired");
    assert_eq!(bad("exp", json!(null)), "token expired");
    assert_eq!(bad("nbf", json!(NOW + 61)), "nbf in the future");
    assert_eq!(bad("iat", json!(NOW + 61)), "iat in the future");
    let mut c = claims();
    c["nbf"] = json!(NOW + 60);
    assert!(es(&o, &k, c).is_ok(), "60s skew allowed for nbf");
    assert_eq!(bad("sub", json!("")), "missing username claim");
    assert_eq!(bad("sub", json!(5)), "missing username claim");
}

#[test]
fn rejected_signatures() {
    let (o, k) = setup(flags());
    let t = sign_es(&k.ec, json!({"alg": "ES256", "kid": "ec"}), &claims());
    let mut c = claims();
    c["sub"] = json!("mallory");
    let forged = format!(
        "{}.{}.{}",
        t.split('.').next().unwrap(),
        enc(c.to_string().as_bytes()),
        t.split('.').nth(2).unwrap()
    );
    assert_eq!(o.verify(&forged, NOW).unwrap_err(), "bad signature");
    let body = |alg: &str| {
        format!(
            "{}.{}",
            enc(json!({"alg": alg}).to_string().as_bytes()),
            enc(claims().to_string().as_bytes())
        )
    };
    assert_eq!(o.verify(&format!("{}.", body("none")), NOW).unwrap_err(), "unsupported alg");
    assert_eq!(o.verify(&format!("{}.AAAA", body("HS256")), NOW).unwrap_err(), "unsupported alg");
    let t = sign_es(&k.ec, json!({"alg": "ES256", "kid": "nope"}), &claims());
    assert_eq!(o.verify(&t, NOW).unwrap_err(), "no matching key");
    let t = sign_es(&k.ec, json!({"alg": "RS256", "kid": "ec"}), &claims());
    assert_eq!(o.verify(&t, NOW).unwrap_err(), "no matching key");
    assert_eq!(o.verify("a.b", NOW).unwrap_err(), "malformed jwt");
    assert_eq!(o.verify(&format!("{t}.x"), NOW).unwrap_err(), "malformed jwt");
}

#[test]
fn email_prefixes_and_groups() {
    let f = OidcFlags {
        username_claim: Some("email".into()),
        groups_claim: Some("groups".into()),
        groups_prefix: "oidc:".into(),
        ..flags()
    };
    let (o, k) = setup(f);
    let mut c = claims();
    c["email"] = json!("a@x.io");
    c["groups"] = json!(["dev", "ops"]);
    let id = es(&o, &k, c.clone()).unwrap();
    assert_eq!(
        (id.user.as_str(), id.groups),
        ("a@x.io", vec!["oidc:dev".to_string(), "oidc:ops".into()])
    );
    c["groups"] = json!("dev");
    assert_eq!(es(&o, &k, c.clone()).unwrap().groups, vec!["oidc:dev"]);
    c["groups"] = json!([1]);
    assert_eq!(es(&o, &k, c.clone()).unwrap_err(), "bad groups claim");
    c["groups"] = json!("dev");
    c["email_verified"] = json!(false);
    assert_eq!(es(&o, &k, c.clone()).unwrap_err(), "email not verified");
    let mut m = c.clone();
    m["groups"] = json!(["system:masters"]);
    let (o2, k2) = setup(OidcFlags { groups_claim: Some("groups".into()), ..flags() });
    assert_eq!(es(&o2, &k2, m).unwrap_err(), "identity prefix is reserved");
    c["email_verified"] = json!(true);
    assert!(es(&o, &k, c).is_ok());

    let (o, k) = setup(OidcFlags { username_prefix: Some("-".into()), ..flags() });
    assert_eq!(es(&o, &k, claims()).unwrap().user, "alice");
    let (o, k) = setup(OidcFlags { username_prefix: Some("oidc:".into()), ..flags() });
    assert_eq!(es(&o, &k, claims()).unwrap().user, "oidc:alice");
}

mod rbac {
    use crate::api::Identity;
    use crate::authz::*;
    use serde_json::{Value, json};

    fn id(u: &str, g: &[&str]) -> Identity {
        Identity { user: u.into(), groups: g.iter().map(|s| s.to_string()).collect() }
    }
    fn role(name: &str, rules: Value) -> Value {
        json!({"metadata":{"name":name},"rules":rules})
    }
    fn bind(role: &str, kind: &str, who: &str) -> Value {
        json!({"metadata":{"name":format!("{role}-{who}")},"roleRef":{"name":role},"subjects":[{"kind":kind,"name":who}]})
    }
    fn obj(name: &str, labels: Value) -> Value {
        json!({"metadata":{"name":name,"labels":labels}})
    }
    fn rq<'a>(verb: &'a str, ns: &'a str, name: Option<&'a str>) -> Request<'a> {
        Request {
            verb,
            api_group: "example.com",
            resource: "widgets",
            namespace: ns,
            name,
            selector_eq: &[],
            old: None,
            new: None,
        }
    }
    fn alice() -> Identity {
        id("alice", &["dev"])
    }
    fn one(rule: Value) -> Rbac {
        Rbac::new(&[role("r", json!([rule]))], &[bind("r", "User", "alice")])
    }

    // Compare the coarse request gates to the object decision over the whole product.
    #[test]
    fn authorization_matrix() {
        for restricted in [false, true] {
            let mut rule = json!({"apiGroups":["example.com"],"resources":["widgets"],"verbs":["get","list","watch","create"]});
            if restricted {
                rule["namespaces"] = json!(["a"]);
                rule["resourceNames"] = json!(["x"]);
            }
            let rb = one(rule);
            for who in [alice(), id("bob", &[]), id("root", &["system:masters"])] {
                assert_eq!(rb.has_any_rule(&who), who.user != "bob");
                for ns in ["", "a", "b"] {
                    for verb in ["get", "create", "list", "watch", "delete", "deletecollection"] {
                        for name in [None, Some("x"), Some("X")] {
                            for (group, resource) in [
                                ("example.com", "widgets"),
                                ("", "widgets"),
                                ("example.com", "gadgets"),
                            ] {
                                let q =
                                    Request { api_group: group, resource, ..rq(verb, ns, name) };
                                let master = who.user == "root";
                                let may = master
                                    || who.user == "alice"
                                        && group == "example.com"
                                        && resource == "widgets"
                                        && !verb.starts_with("delete")
                                        && (!restricted || ns == "a");
                                assert_eq!(rb.may(&who, verb, group, resource, ns), may);
                                assert_eq!(
                                    rb.check(&who, &q).is_ok(),
                                    may && (master || !restricted || name == Some("x"))
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn label_selector_object_verbs() {
        let rb = one(
            json!({"apiGroups":["*"],"resources":["*"],"verbs":["*"],"labelSelector":{"matchLabels":{"team":"a"}}}),
        );
        let cases = [
            (obj("x", json!({"team":"a"})), true),
            (obj("x", json!({"team":"b"})), false),
            (json!({"metadata":{"name":"x"}}), false),
            (obj("x", Value::Null), false),
            (obj("x", json!({"team":1})), false),
            (obj("x", json!({"Team":"a"})), false),
        ];
        let a = alice();
        let check = |verb, old, new, allowed| {
            let q = Request { old, new, ..rq(verb, "ns", Some("x")) };
            assert_eq!(rb.check(&a, &q).is_ok(), allowed, "{verb}: {old:?} -> {new:?}");
        };
        check("get", None, None, false); // Fail closed without an object.
        for (old, visible) in &cases {
            check("get", Some(old), None, *visible);
            check("delete", Some(old), None, *visible);
            check("create", None, Some(old), *visible);
            for (new, stays_visible) in &cases {
                // A label edit cannot move an object into or out of the caller's scope.
                for verb in ["update", "patch"] {
                    check(verb, Some(old), Some(new), *visible && *stays_visible);
                }
            }
        }
    }

    #[test]
    fn label_selector_list_watch() {
        let rb = one(
            json!({"apiGroups":["*"],"resources":["*"],"verbs":["*"],"labelSelector":{"matchLabels":{"team":"a","env":"p"}}}),
        );
        let check = |sel: &[(&str, &str)], allowed| {
            let s: Vec<(String, String)> =
                sel.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
            for verb in ["list", "watch", "deletecollection"] {
                let q = Request { selector_eq: &s, ..rq(verb, "ns", None) };
                assert_eq!(rb.check(&alice(), &q).is_ok(), allowed, "{verb}: {sel:?}");
            }
        };
        check(&[("env", "p"), ("team", "a"), ("x", "y")], true);
        check(&[("team", "a")], false);
        check(&[("team", "a"), ("env", "q")], false);
        check(&[], false);
    }

    #[test]
    fn protected_labels() {
        let all = json!([{"apiGroups":["*"],"resources":["*"],"verbs":["*"]}]);
        let owner = json!({"metadata":{"name":"owner"},"rules":[],"labelRules":[
            {"labelKeys":["tier"],"verbs":["set"]}, {"labelKeys":["example.com/*"],"verbs":["*"]}
        ]});
        let unbound = json!({"metadata":{"name":"unbound"},"rules":[],"labelRules":[
            {"labelKeys":["reserved"],"verbs":["set"]}
        ]});
        let rb = Rbac::new(
            &[role("all", all), owner, unbound],
            &[bind("all", "Group", "dev"), bind("owner", "User", "carol")],
        );
        let (alice, carol) = (alice(), id("carol", &["dev"]));
        let w = |who: &Identity, verb, old: Option<Value>, new: Option<Value>| {
            let mut q = rq(verb, "ns", Some("x"));
            q.old = old.as_ref();
            q.new = new.as_ref();
            rb.check(who, &q)
        };
        let o = |l: Value| Some(obj("x", l));
        // add / remove / change / unchanged
        let e = w(&alice, "create", None, o(json!({"tier":"1"}))).unwrap_err();
        assert_eq!(e.0, r#"user "alice" cannot set protected label "tier""#);
        assert!(w(&alice, "update", o(json!({"tier":"1"})), o(json!({}))).is_err());
        assert!(w(&alice, "update", o(json!({"tier":"1"})), Some(json!({"metadata":{}}))).is_err());
        assert!(w(&alice, "update", o(json!({"tier":"1"})), o(Value::Null)).is_err());
        assert!(w(&alice, "patch", o(json!({"tier":"1"})), o(json!({"tier":"2"}))).is_err());
        assert!(w(&alice, "patch", o(json!({"tier":"1"})), o(json!({"tier":1}))).is_err());
        assert!(w(&alice, "patch", o(json!({"tier":"1"})), o(json!({"tier":"1","x":"y"}))).is_ok());
        assert!(w(&alice, "create", None, o(json!({"Tier":"1"}))).is_ok()); // different key
        assert!(w(&alice, "create", None, o(json!({"example.com/a":"1"}))).is_err()); // prefix
        assert!(w(&alice, "create", None, o(json!({"example.org/a":"1"}))).is_ok());
        assert!(w(&alice, "delete", o(json!({"tier":"1"})), None).is_ok());
        assert!(w(&carol, "create", None, o(json!({"tier":"1","example.com/b":"x"}))).is_ok());
        assert!(w(&carol, "create", None, o(json!({"reserved":"1"}))).is_err());
        assert!(w(&carol, "update", o(json!({"tier":"1"})), o(json!({}))).is_ok());
        // label rights alone grant no verbs
        assert!(w(&id("carol", &[]), "create", None, o(json!({"tier":"1"}))).is_err());
    }

    #[test]
    fn masters_groups_union_and_invalid() {
        let r1 = role("r1", json!([{"apiGroups":["*"],"resources":["*"],"verbs":["get"]}]));
        let r2 = role("r2", json!([{"apiGroups":["*"],"resources":["*"],"verbs":["delete"]}]));
        let bad = role(
            "bad",
            json!([{"apiGroups":["*"],"resources":["*"],"verbs":["*"],"labelSelector":{"matchLabels":{"a":1}}}]),
        );
        let lr = json!({"metadata":{"name":"lr"},"rules":[],"labelRules":[{"labelKeys":["p"],"verbs":["set"]}]});
        let rb = Rbac::new(
            &[r1, r2, bad, lr, json!(null), json!({"rules":"x"}), json!([1])],
            &[
                bind("r1", "Group", "dev"),
                bind("r2", "User", "alice"),
                bind("r1", "User", "g:ops"),
                bind("r2", "Group", "u:bob"),
                bind("bad", "User", "alice"),
                bind("ghost", "User", "alice"),
                json!({"metadata":{"name":"b"},"roleRef":{"name":"r2"},"subjects":[{"kind":"Robot","name":"bob"}]}),
                json!(42),
            ],
        );
        assert!(rb.check(&alice(), &rq("get", "a", Some("x"))).is_ok());
        assert!(rb.check(&alice(), &rq("delete", "a", Some("x"))).is_ok());
        assert!(rb.check(&alice(), &rq("create", "a", Some("x"))).is_err()); // bad role ignored
        assert!(rb.check(&id("alice", &[]), &rq("get", "a", Some("x"))).is_err());
        assert!(rb.check(&id("bob", &[]), &rq("delete", "a", Some("x"))).is_err());
        assert!(rb.check(&id("dev", &[]), &rq("get", "a", Some("x"))).is_err()); // user/group namespaces distinct
        assert!(rb.has_any_rule(&id("g:ops", &[])));
        assert!(rb.has_any_rule(&id("bob", &["u:bob"])));
        assert!(!rb.has_any_rule(&id("bob", &["ops"])));
        assert!(!rb.has_any_rule(&id("u:bob", &["g:ops"])));
        let m = id("root", &["system:masters"]);
        let mut q = rq("create", "a", Some("x"));
        let n = obj("x", json!({"p":"v"}));
        q.new = Some(&n);
        assert!(rb.check(&m, &q).is_ok());
        assert!(rb.check(&id("x", &["dev"]), &q).is_err());
    }

    #[test]
    fn validation() {
        let ok = json!({"apiGroups":[""],"resources":["w"],"verbs":["get","*"]});
        assert!(validate_role(&role("r", json!([ok]))).is_ok());
        assert!(validate_role(&json!({"rules":[]})).is_err());
        assert!(validate_role(&json!({"metadata":{"name":"r"}})).is_err());
        for bad in [
            json!({"apiGroups":[],"resources":["w"],"verbs":["get"]}),
            json!({"apiGroups":[""],"resources":["w"],"verbs":["GET"]}),
            json!({"apiGroups":[""],"resources":["w"],"verbs":["get"],"namespaces":"a"}),
            json!({"apiGroups":[""],"resources":["w"],"verbs":["get"],"resourceNames":[""]}),
            json!({"apiGroups":[""],"resources":["w"],"verbs":["get"],"labelSelector":{"matchLabels":{}}}),
            json!({"apiGroups":[""],"resources":["w"],"verbs":["get"],"labelSelector":{"matchExpressions":[]}}),
        ] {
            assert!(validate_role(&role("r", json!([bad]))).is_err());
        }
        let lr = |l: Value| json!({"metadata":{"name":"r"},"rules":[],"labelRules":l});
        assert!(validate_role(&lr(json!([{"labelKeys":["a/*"],"verbs":["set"]}]))).is_ok());
        assert!(validate_role(&lr(json!([{"labelKeys":["a*b"],"verbs":["set"]}]))).is_err());
        assert!(validate_role(&lr(json!([{"labelKeys":["a"],"verbs":["get"]}]))).is_err());
        assert!(validate_role(&lr(json!([{"labelKeys":[],"verbs":["set"]}]))).is_err());
        assert!(validate_role(&lr(json!("x"))).is_err());
        assert!(validate_binding(&bind("r", "User", "a")).is_ok());
        assert!(
            validate_binding(
                &json!({"metadata":{"name":"b"},"subjects":[{"kind":"User","name":"a"}]})
            )
            .is_err()
        );
        assert!(
            validate_binding(
                &json!({"metadata":{"name":"b"},"roleRef":{"name":"r"},"subjects":[]})
            )
            .is_err()
        );
        assert!(validate_binding(&bind("r", "Robot", "a")).is_err());
        assert!(validate_binding(&bind("r", "User", "")).is_err());
    }

    #[test]
    fn escalation_prevention() {
        let admin = role("admin", json!([{"apiGroups":["*"],"resources":["*"],"verbs":["*"]}]));
        let rbw = json!([{"apiGroups":["tenon.io"],"resources":["tenonroles","tenonrolebindings"],"verbs":["create"]},
        {"apiGroups":["example.com"],"resources":["widgets"],"verbs":["get","list"],"namespaces":["a"]}]);
        let rb = Rbac::new(&[admin, role("rbw", rbw)], &[bind("rbw", "User", "alice")]);
        let w = |res: &'static str, new: Value| {
            let mut q = rq("create", "", Some("x"));
            (q.api_group, q.resource) = ("tenon.io", res);
            q.new = Some(&new);
            rb.check(&alice(), &q).is_ok()
        };
        let b = |r: &str| json!({"metadata":{"name":"b"},"roleRef":{"name":r},"subjects":[{"kind":"User","name":"alice"}]});
        assert!(!w("tenonrolebindings", b("admin")), "bind to more powerful role");
        assert!(!w("tenonrolebindings", b("ghost")));
        assert!(w("tenonrolebindings", b("rbw")));
        let r = |rules: Value| role("n", rules);
        assert!(!w("tenonroles", r(json!([{"apiGroups":["*"],"resources":["*"],"verbs":["*"]}]))));
        let sub = json!({"apiGroups":["example.com"],"resources":["widgets"],"verbs":["get"],"namespaces":["a"]});
        assert!(w("tenonroles", r(json!([sub]))));
        let mut wide = sub.clone();
        wide["namespaces"] = json!([]);
        assert!(!w("tenonroles", r(json!([wide]))));
        let mut verb = sub;
        verb["verbs"] = json!(["*"]);
        assert!(!w("tenonroles", r(json!([verb]))));
        let lr = json!({"metadata":{"name":"n"},"rules":[],"labelRules":[{"labelKeys":["k"],"verbs":["set"]}]});
        assert!(!w("tenonroles", lr), "label rules protect keys for everyone");
        let m = id("root", &["system:masters"]);
        let mut q = rq("create", "", Some("x"));
        (q.api_group, q.resource) = ("tenon.io", "tenonrolebindings");
        let nb = b("admin");
        q.new = Some(&nb);
        assert!(rb.check(&m, &q).is_ok());
    }

    #[test]
    fn validation_requires_lists_and_names() {
        // A missing list is an error even for optional sections' required entries.
        let no_verbs =
            json!({"metadata":{"name":"r"},"rules":[{"apiGroups":[""],"resources":["w"]}]});
        assert!(validate_role(&no_verbs).is_err());
        let no_keys = json!({"metadata":{"name":"r"},"rules":[],"labelRules":[{"verbs":["set"]}]});
        assert!(validate_role(&no_keys).is_err());
        let no_name = json!({"metadata":{"name":""},"rules":[]});
        assert!(validate_role(&no_name).is_err());
        let no_binding_name = json!({"metadata":{"name":""},"roleRef":{"name":"r"},
        "subjects":[{"kind":"User","name":"a"}]});
        assert!(validate_binding(&no_binding_name).is_err());
        let no_roleref = json!({"metadata":{"name":"b"},"roleRef":{"name":""},
        "subjects":[{"kind":"User","name":"a"}]});
        assert!(validate_binding(&no_roleref).is_err());
    }
}
