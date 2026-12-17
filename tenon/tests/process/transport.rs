mod authn {
    //! End-to-end authn: OIDC bearer tokens against a local HTTPS issuer, and front-proxy headers.
    //! Requires `openssl` and `curl` (like ./smoke.sh kubectl).

    use crate::port as free_port;
    use crate::tls::{ca, cert_with, dir, sh};
    use ring::rand::SystemRandom;
    use ring::signature::{
        ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair, RSA_PKCS1_SHA256, RsaKeyPair,
        RsaPublicKeyComponents,
    };
    use serde_json::{Value, json};
    use std::io::{BufRead, BufReader};
    use std::path::Path;
    use std::process::{Child, Command, Stdio};
    use std::sync::Arc;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::rustls;
    use tokio_rustls::rustls::pki_types::pem::PemObject;
    use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};

    fn enc(b: &[u8]) -> String {
        const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut s = String::new();
        for c in b.chunks(3) {
            let n = (c.iter().enumerate()).fold(0u32, |n, (i, &x)| n | (x as u32) << (16 - 8 * i));
            for i in 0..=c.len() {
                s.push(A[(n >> (18 - 6 * i) & 63) as usize] as char);
            }
        }
        s
    }

    /// The RS256 issuer test serves an RSA JWK from the server key, so that cert needs an RSA key.
    fn rsa_cert(dir: &Path, ca: &str, name: &str, subj: &str, ext: &str) {
        sh(
            dir,
            &format!(
                "printf 'basicConstraints=CA:FALSE\n{ext}\n' > {name}.ext
             openssl req -newkey rsa:2048 -nodes -keyout {name}.key -out {name}.csr \
             -subj '{subj}' 2>/dev/null
             openssl x509 -req -in {name}.csr -CA {ca}.crt -CAkey {ca}.key -CAcreateserial \
             -out {name}.crt -days 1 -extfile {name}.ext 2>/dev/null"
            ),
        );
    }

    async fn issuer(
        dir: &Path,
        port: u16,
        jwks: Arc<std::sync::Mutex<Vec<Value>>>,
        close_notify: bool,
    ) {
        let certs = CertificateDer::pem_file_iter(dir.join("server.crt"))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        let key = PrivateKeyDer::from_pem_file(dir.join("server.key")).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", port)).await.unwrap();
        let iss = format!("https://localhost:{port}");
        tokio::spawn(async move {
            loop {
                let (s, _) = listener.accept().await.unwrap();
                let Ok(mut s) = acceptor.accept(s).await else {
                    continue;
                };
                let mut buf = vec![0; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let body = if buf[..n].starts_with(b"GET /.well-known/openid-configuration ") {
                    json!({"issuer": iss, "jwks_uri": format!("{iss}/jwks")})
                } else {
                    json!({"keys": *jwks.lock().unwrap()})
                };
                let resp =
                    format!("HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n{body}");
                let _ = s.write_all(resp.as_bytes()).await;
                // Otherwise drop the stream without a TLS alert, as some issuers do.
                if close_notify {
                    let _ = s.shutdown().await;
                }
            }
        });
    }

    fn ec_key(kid: &str) -> (EcdsaKeyPair, Value) {
        let rng = SystemRandom::new();
        let pk = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let key =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pk.as_ref(), &rng).unwrap();
        let p = key.public_key().as_ref();
        let jwk = json!({"kty": "EC", "crv": "P-256", "kid": kid, "x": enc(&p[1..33]), "y": enc(&p[33..])});
        (key, jwk)
    }

    fn ec_token(key: &EcdsaKeyPair, kid: &str, claims: Value) -> String {
        let msg = format!(
            "{}.{}",
            enc(json!({"alg": "ES256", "kid": kid}).to_string().as_bytes()),
            enc(claims.to_string().as_bytes())
        );
        let sig = key.sign(&SystemRandom::new(), msg.as_bytes()).unwrap();
        format!("{msg}.{}", enc(sig.as_ref()))
    }

    async fn start_node(d: &Path) -> (Child, u16) {
        let port = free_port();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_tenon"));
        cmd.args(["node", "--listen", &format!("127.0.0.1:{port}")]);
        cmd.args(["--cert", "server.crt", "--key", "server.key", "--client-ca", "ca.crt"]);
        let child = cmd.current_dir(d).stderr(Stdio::null()).spawn().unwrap();
        for _ in 0..100 {
            if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        (child, port)
    }

    fn admin(d: &Path, port: u16, path: &str, obj: Value) -> Value {
        let add = Command::new("curl")
            .current_dir(d)
            .args([
                "-fsS",
                "--cacert",
                "ca.crt",
                "--cert",
                "admin.crt",
                "--key",
                "admin.key",
                "-H",
                "Content-Type: application/json",
                "-d",
                &obj.to_string(),
                &format!("https://localhost:{port}{path}"),
            ])
            .output()
            .unwrap();
        assert!(add.status.success(), "{path}: {}", String::from_utf8_lossy(&add.stderr));
        serde_json::from_slice(&add.stdout).unwrap()
    }

    const TENANTS: &str = "/apis/tenon.io/v1/tenontenants";

    fn tenant(d: &Path, port: u16, name: &str, spec: Value) -> String {
        let t = admin(
            d,
            port,
            TENANTS,
            json!({"apiVersion":"tenon.io/v1","kind":"TenonTenant","metadata":{"name":name},"spec":spec}),
        );
        format!("/tenants/{}", t["metadata"]["uid"].as_str().unwrap())
    }

    fn trust(d: &Path, iss: &str) -> Value {
        json!({"issuerURL":iss, "clientID":"tenon", "caBundle":std::fs::read_to_string(d.join("ca.crt")).unwrap()})
    }

    fn stop_node(mut child: Child, d: &Path) {
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(d);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn oidc_tolerates_missing_close_notify() {
        let d = &dir("authn-noce");
        ca(d, "ca");
        cert_with(d, "ca", "server", "/CN=localhost", "subjectAltName=DNS:localhost,IP:127.0.0.1");
        cert_with(d, "ca", "admin", "/CN=admin/O=system:masters", "extendedKeyUsage=clientAuth");
        let (key, jwk) = ec_key("k1");
        let jwks = Arc::new(std::sync::Mutex::new(vec![jwk]));
        let iport = free_port();
        issuer(d, iport, jwks, false).await;
        let iss = format!("https://localhost:{iport}");
        let (child, port) = start_node(d).await;
        let base = tenant(d, port, "test", json!({"oidc":[trust(d, &iss)]}));
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        let token =
            ec_token(&key, "k1", json!({"iss":iss, "aud":"tenon", "sub":"alice", "exp":now+300}));
        let code = request(
            d,
            port,
            &format!("{base}/version"),
            &["-H", &format!("Authorization: Bearer {token}")],
        );
        stop_node(child, d);
        assert_eq!(code, "200", "discovery failed when the issuer omitted close_notify");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn oidc_tenant_scope_rbac_and_watch_lifetime() {
        let d = &dir("authn-tenant");
        ca(d, "ca");
        cert_with(d, "ca", "server", "/CN=localhost", "subjectAltName=DNS:localhost,IP:127.0.0.1");
        cert_with(d, "ca", "admin", "/CN=admin/O=system:masters", "extendedKeyUsage=clientAuth");
        let (key, jwk) = ec_key("k1");
        let iport = free_port();
        issuer(d, iport, Arc::new(std::sync::Mutex::new(vec![jwk])), true).await;
        let iss = format!("https://localhost:{iport}");
        let (child, port) = start_node(d).await;
        let mut config = trust(d, &iss);
        config["usernameClaim"] = json!("login");
        config["groupsClaim"] = json!("teams");
        let base = tenant(d, port, "acme", json!({"oidc":[config]}));
        let shared = tenant(d, port, "shared", json!({"oidc":[config]}));
        config["clientID"] = json!("other");
        let other = tenant(d, port, "other", json!({"oidc":[config]}));
        let token = |login: &str, team: &str, ttl| {
            let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
            let jwt = ec_token(
                &key,
                "k1",
                json!({"iss":iss, "aud":"tenon", "sub":"id",
                "login":login, "teams":[team], "exp":now+ttl}),
            );
            format!("Authorization: Bearer {jwt}")
        };
        let alice = token("alice", "system:masters", 300u64);
        let get = |path: &str| request(d, port, path, &["-H", &alice]);
        let api = format!("{base}/apis/tenon.io/v1");
        let ns = format!("{api}/tenonnamespaces");
        assert_eq!(get("/version"), "401");
        assert_eq!(get(&format!("{other}/version")), "401");
        assert_eq!(get(&format!("{base}/version")), "200");
        assert_eq!(request(d, port, &ns, &["-H", &alice, "-H", "Tenon-Scope: platform"]), "401");
        assert_eq!(get(&ns), "403", "a group claim does not grant platform privileges");

        admin(
            d,
            port,
            &ns,
            json!({"apiVersion":"tenon.io/v1","kind":"TenonNamespace",
            "metadata":{"name":"demo"}}),
        );
        admin(
            d,
            port,
            &format!("{api}/tenonroles"),
            json!({"apiVersion":"tenon.io/v1",
            "kind":"TenonRole","metadata":{"name":"read"},"rules":[{"apiGroups":["tenon.io"],
            "resources":["tenonnamespaces"],"verbs":["list","watch"]}]}),
        );
        admin(
            d,
            port,
            &format!("{api}/tenonrolebindings"),
            json!({"apiVersion":"tenon.io/v1",
            "kind":"TenonRoleBinding","metadata":{"name":"read"},"roleRef":{"name":"read"},
            "subjects":[{"kind":"User","name":"oidc:alice"},{"kind":"Group","name":"oidc:dev"}]}),
        );
        assert_eq!(get(&ns), "200");
        // Same issuer, audience and token; only acme has a binding for Alice.
        assert_eq!(get(&format!("{shared}/apis/tenon.io/v1/tenonnamespaces")), "403");
        assert_eq!(get(&format!("{api}/tenonroles")), "403");
        assert_eq!(request(d, port, &ns, &["-H", &token("bob", "ops", 300)]), "403");

        // Wait for the initial ADDED before changing trust so revocation is
        // exercised on a live stream, not just at the next request.
        let watch = |header: &str, revoke: bool| {
            let mut curl = Command::new("curl")
                .current_dir(d)
                .args(["-fsSN", "--max-time", "12", "--cacert", "ca.crt", "-H", header])
                .arg(format!("https://localhost:{port}{ns}?watch=1"))
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let mut events = BufReader::new(curl.stdout.take().unwrap())
                .lines()
                .map(|line| serde_json::from_str::<Value>(&line.unwrap()).unwrap());
            assert_eq!(events.next().unwrap()["type"], "ADDED");
            if revoke {
                let code = request(
                    d,
                    port,
                    &format!("{TENANTS}/acme"),
                    &[
                        "--cert",
                        "admin.crt",
                        "--key",
                        "admin.key",
                        "-X",
                        "PATCH",
                        "-H",
                        "Content-Type: application/merge-patch+json",
                        "-d",
                        r#"{"spec":{"oidc":null}}"#,
                    ],
                );
                assert_eq!(code, "200");
            }
            let end = events.next().unwrap();
            assert!(curl.wait().unwrap().success());
            assert_eq!(end["type"], "ERROR");
            end["object"]["code"].clone()
        };
        assert_eq!(watch(&token("bob", "dev", 3), false), 401);
        assert_eq!(watch(&alice, true), 410);
        let revoked = get(&ns);
        stop_node(child, d);
        assert_eq!(revoked, "401");
    }

    /// Registration succeeds while the issuer is unreachable. Bearer requests
    /// fail closed until a retry loads the signing keys.
    #[tokio::test(flavor = "multi_thread")]
    async fn oidc_starts_without_issuer() {
        let d = &dir("authn-down");
        ca(d, "ca");
        cert_with(d, "ca", "server", "/CN=localhost", "subjectAltName=DNS:localhost,IP:127.0.0.1");
        cert_with(d, "ca", "admin", "/CN=admin/O=system:masters", "extendedKeyUsage=clientAuth");

        let (key, jwk) = ec_key("k1");
        let jwks = Arc::new(std::sync::Mutex::new(vec![jwk]));
        // Nothing listens on the issuer port yet.
        let iport = free_port();
        let iss = format!("https://localhost:{iport}");

        let (child, port) = start_node(d).await;
        let base = tenant(d, port, "test", json!({"oidc":[trust(d, &iss)]}));

        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        let claims = json!({"iss": iss, "aud": "tenon", "sub": "alice", "exp": now + 300});
        let token = ec_token(&key, "k1", claims);
        let bearer = format!("Authorization: Bearer {token}");

        // The node serves (client cert auth) and rejects the token while the IdP is down.
        let admin = request(d, port, "/version", &["--cert", "admin.crt", "--key", "admin.key"]);
        let get = || request(d, port, &format!("{base}/version"), &["-H", &bearer]);
        let down = get();
        assert_eq!(admin, "200", "node did not start without the issuer");
        assert_eq!(down, "401", "token accepted without any keys");

        // Once the issuer appears, a later request can load the keys.
        issuer(d, iport, jwks, true).await;
        let t = std::time::Instant::now();
        let mut up = get();
        while up != "200" && t.elapsed() < Duration::from_secs(20) {
            tokio::time::sleep(Duration::from_millis(50)).await;
            up = get();
        }
        stop_node(child, d);
        assert_eq!(up, "200", "JWKS fetch never recovered");
    }

    /// A client cert whose notAfter is `secs` from now (OpenSSL's `-days` has only day resolution).
    fn short_cert(dir: &Path, ca: &str, name: &str, cn: &str, secs: u64) -> u64 {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        let end_epoch = now + secs;
        let date = |t: u64| {
            let out = Command::new("date")
                .args(["-u", "-d", &format!("@{t}"), "+%y%m%d%H%M%SZ"])
                .output()
                .unwrap();
            assert!(out.status.success());
            String::from_utf8(out.stdout).unwrap().trim().to_string()
        };
        let (start, end) = (date(now - 60), date(end_epoch));
        sh(
        dir,
        &format!(
            "openssl req -newkey rsa:2048 -nodes -keyout {name}.key -out {name}.csr \
             -subj '/CN={cn}' 2>/dev/null
             touch {name}-index.txt
             echo 1000 > {name}-serial
             printf '[ca]\\ndefault_ca=CA_default\\n[CA_default]\\ndatabase={name}-index.txt\\n\
             serial={name}-serial\\nnew_certs_dir=.\\ncertificate={ca}.crt\\nprivate_key={ca}.key\\n\
             default_md=sha256\\npolicy=policy\\nx509_extensions=ext\\n\
             [policy]\\ncommonName=supplied\\n\
             [ext]\\nbasicConstraints=CA:FALSE\\nextendedKeyUsage=clientAuth\\n' > {name}-ca.cnf
             openssl ca -config {name}-ca.cnf -batch -notext -in {name}.csr -out {name}.crt \
             -startdate {start} -enddate {end} 2>/dev/null"
        ),
    );
        end_epoch
    }

    fn request(dir: &Path, port: u16, path: &str, args: &[&str]) -> String {
        let out = Command::new("curl")
            .args(["-s", "-o", "/dev/null", "-w", "%{http_code}", "--cacert", "ca.crt"])
            .args(args)
            .arg(format!("https://localhost:{port}{path}"))
            .current_dir(dir)
            .output()
            .unwrap();
        String::from_utf8(out.stdout).unwrap()
    }

    /// A connection authenticated by a client cert must not outlive the cert: HTTP/2 and long
    /// watches would otherwise keep using the identity minted at the handshake.
    #[tokio::test(flavor = "multi_thread")]
    async fn client_cert_expiry_closes_connection() {
        let d = &dir("authn-expiry");
        ca(d, "ca");
        cert_with(d, "ca", "server", "/CN=localhost", "subjectAltName=DNS:localhost,IP:127.0.0.1");
        let (child, port) = start_node(d).await;

        let expires = short_cert(d, "ca", "short", "short", 6);
        let certs = CertificateDer::pem_file_iter(d.join("short.crt"))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let key = PrivateKeyDer::from_pem_file(d.join("short.key")).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        let (added, _) = roots.add_parsable_certificates(
            CertificateDer::pem_file_iter(d.join("ca.crt")).unwrap().map(|c| c.unwrap()),
        );
        assert_eq!(added, 1);
        let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(certs, key)
        .unwrap();
        let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let mut tls =
            tokio_rustls::TlsConnector::from(Arc::new(cfg)).connect(name, tcp).await.unwrap();

        tls.write_all(b"GET /version HTTP/1.1\r\nHost: localhost\r\n\r\n").await.unwrap();
        let mut buf = [0u8; 4096];
        let mut resp = Vec::new();
        while !resp.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = tokio::time::timeout(Duration::from_secs(3), tls.read(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert!(n > 0, "EOF before response headers");
            resp.extend_from_slice(&buf[..n]);
        }
        let head = String::from_utf8_lossy(&resp);
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");

        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let left = Duration::from_secs(expires).saturating_sub(now);
        assert!(left > Duration::from_secs(2), "cert expires too soon");
        let t0 = std::time::Instant::now();
        let mut closed = false;
        while t0.elapsed() < left + Duration::from_secs(4) {
            match tokio::time::timeout(Duration::from_secs(1), tls.read(&mut buf)).await {
                Ok(Ok(0)) | Ok(Err(_)) => {
                    closed = true;
                    break;
                }
                Ok(Ok(_)) => {}
                Err(_) => {}
            }
        }
        let elapsed = t0.elapsed();
        stop_node(child, d);
        // Hyper's idle HTTP/1 header timeout is 10s; the cert must close the connection first.
        assert!(
            closed
                && elapsed >= left.saturating_sub(Duration::from_millis(100))
                && elapsed < left + Duration::from_secs(3),
            "connection closed at {elapsed:?}, cert expiry was in {left:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn oidc_and_front_proxy() {
        let d = &dir("authn-proxy");
        ca(d, "ca");
        ca(d, "rhca");
        rsa_cert(d, "ca", "server", "/CN=localhost", "subjectAltName=DNS:localhost,IP:127.0.0.1");
        cert_with(d, "ca", "admin", "/CN=admin/O=system:masters", "extendedKeyUsage=clientAuth");
        cert_with(d, "ca", "anon", "/O=nobody", "extendedKeyUsage=clientAuth");
        cert_with(d, "rhca", "proxy", "/CN=front-proxy", "extendedKeyUsage=clientAuth");
        cert_with(d, "rhca", "other", "/CN=other", "extendedKeyUsage=clientAuth");

        let rng = SystemRandom::new();
        let (key, jwk) = ec_key("k1");
        // An RS256 issuer: fetch must also load RSA JWKs (`n`, `e`), not just P-256 ones.
        sh(d, "openssl pkcs8 -topk8 -nocrypt -in server.key -outform DER -out rsa.p8");
        let rsa = RsaKeyPair::from_pkcs8(&std::fs::read(d.join("rsa.p8")).unwrap()).unwrap();
        let RsaPublicKeyComponents { n, e } = RsaPublicKeyComponents::<Vec<u8>>::from(rsa.public());
        let rs_jwk = json!({"kty": "RSA", "kid": "r1", "n": enc(&n), "e": enc(&e)});
        // A second issuer with the same key: tokens must still match the issuer's own client ID.
        let iport2 = free_port();
        let jwks2 = Arc::new(std::sync::Mutex::new(vec![jwk.clone()]));
        issuer(d, iport2, jwks2, true).await;
        let iss2 = format!("https://localhost:{iport2}");
        let jwks = Arc::new(std::sync::Mutex::new(vec![jwk, rs_jwk]));
        let iport = free_port();
        issuer(d, iport, jwks.clone(), true).await;
        let iss = format!("https://localhost:{iport}");

        let (child, port) = start_node(d).await;
        let mut one = trust(d, &iss);
        one["prefix"] = json!("one");
        let mut two = trust(d, &iss2);
        two["prefix"] = json!("two");
        two["clientID"] = json!("tenon2");
        let base = tenant(
            d,
            port,
            "test",
            json!({"oidc":[one,two],
            "frontProxy":{"caBundle":std::fs::read_to_string(d.join("rhca.crt")).unwrap(),"allowedNames":["front-proxy"]}}),
        );
        let version = format!("{base}/version");
        let get = |args: &[&str]| request(d, port, &version, args);
        let origin = |args: &[&str]| request(d, port, "/version", args);

        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        let token = |claims| ec_token(&key, "k1", claims);
        let good = token(json!({"iss": iss, "aud": "tenon", "sub": "alice", "exp": now + 300}));
        let expired = token(json!({"iss": iss, "aud": "tenon", "sub": "alice", "exp": now - 1}));
        let rsa_token = |claims: Value| {
            let msg = format!(
                "{}.{}",
                enc(json!({"alg": "RS256", "kid": "r1"}).to_string().as_bytes()),
                enc(claims.to_string().as_bytes())
            );
            let mut sig = vec![0; rsa.public().modulus_len()];
            rsa.sign(&RSA_PKCS1_SHA256, &rng, msg.as_bytes(), &mut sig).unwrap();
            format!("{msg}.{}", enc(&sig))
        };
        let rs_good =
            rsa_token(json!({"iss": iss, "aud": "tenon", "sub": "carol", "exp": now + 300}));
        let rs_bad = rsa_token(json!({"iss": iss, "aud": "tenon", "sub": "carol", "exp": now - 1}));
        let bearer = |t: &str| format!("Authorization: Bearer {t}");
        let (cs, cr) = (get(&["-H", &bearer(&good)]), get(&["-H", &bearer(&expired)]));
        let (rs, rs_expired) = (get(&["-H", &bearer(&rs_good)]), get(&["-H", &bearer(&rs_bad)]));
        let second = |aud: &str| {
            let t = token(json!({"iss": iss2, "aud": aud, "sub": "dan", "exp": now + 300}));
            get(&["-H", &bearer(&t)])
        };
        let (second, second_aud) = (second("tenon2"), second("tenon"));
        let anon = origin(&[]);
        let admin = origin(&["--cert", "admin.crt", "--key", "admin.key"]);
        let user = "X-Remote-User: bob";
        let anon_hdr = origin(&["--cert", "anon.crt", "--key", "anon.key", "-H", user]);
        let proxy_hdr = origin(&["--cert", "proxy.crt", "--key", "proxy.key", "-H", user]);
        let proxy_none = origin(&["--cert", "proxy.crt", "--key", "proxy.key"]);
        let other_hdr = origin(&["--cert", "other.crt", "--key", "other.key", "-H", user]);
        // An unknown kid triggers an early refresh once the cooldown ends.
        let (key2, jwk2) = ec_key("k2");
        *jwks.lock().unwrap() = vec![jwk2];
        let claims = json!({"iss": iss, "aud": "tenon", "sub": "bob", "exp": now + 300});
        let good2 = ec_token(&key2, "k2", claims);
        let rotated = {
            let t = std::time::Instant::now();
            loop {
                let code = get(&["-H", &bearer(&good2)]);
                if code == "200" || t.elapsed() > Duration::from_secs(15) {
                    break code;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };
        // A connection that never starts the TLS handshake is dropped (slowloris).
        let mut idle = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        idle.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        let t = std::time::Instant::now();
        let closed = std::io::Read::read(&mut idle, &mut [0u8; 1]).is_ok_and(|n| n == 0);
        let idle_secs = t.elapsed().as_secs();
        stop_node(child, d);

        assert_eq!(cs, "200", "valid bearer token");
        assert_eq!(cr, "401", "expired bearer token");
        assert_eq!(rs, "200", "valid RS256 bearer token");
        assert_eq!(rs_expired, "401", "expired RS256 bearer token");
        assert_eq!(second, "200", "second issuer");
        assert_eq!(second_aud, "401", "second issuer, first issuer's client ID");
        assert_eq!(anon, "401", "no credentials");
        assert_eq!(admin, "200", "client cert");
        assert_eq!(anon_hdr, "401", "headers from a normal client cert are ignored");
        assert_eq!(proxy_hdr, "200", "front proxy headers");
        assert_eq!(proxy_none, "401", "requestheader cert alone is not an identity");
        assert_eq!(other_hdr, "000", "wrong proxy CN must close connection");
        assert_eq!(rotated, "200", "token signed by the rotated key");
        assert!(closed && idle_secs < 15, "idle connection closed after {idle_secs}s");
    }

    /// A trusted front proxy's identity headers (user, group and every extra prefix, case-insensitively)
    /// are always stripped; unrelated headers stay.
    #[test]
    fn proxy_strip_removes_identity_headers() {
        let mut h = hyper::HeaderMap::new();
        for (k, v) in [
            ("x-remote-user", "bob"),
            ("X-Remote-Group", "g"),
            ("x-remote-extra-scope", "s"),
            ("authorization", "Bearer t"),
        ] {
            h.insert(
                k.parse::<hyper::header::HeaderName>().unwrap(),
                v.parse::<hyper::header::HeaderValue>().unwrap(),
            );
        }
        tenon::authn::Proxy::strip(&mut h);
        let keys: Vec<_> = h.keys().map(|k| k.as_str()).collect();
        assert_eq!(keys, ["authorization"], "{keys:?}");
    }

    #[test]
    fn front_proxy_identity_reserved_prefix() {
        let dir = std::env::temp_dir().join(format!("tenon-rh-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let d = dir.as_path();
        ca(d, "rhca");
        let proxy = tenon::authn::Proxy::new(&json!({"spec":{"frontProxy":{
            "caBundle":std::fs::read_to_string(d.join("rhca.crt")).unwrap(),"allowedNames":["front-proxy"]}}})).unwrap();
        let ins = |h: &mut hyper::HeaderMap, k: &str, v: &str| {
            h.insert(
                k.parse::<hyper::header::HeaderName>().unwrap(),
                v.parse::<hyper::header::HeaderValue>().unwrap(),
            );
        };

        // Untrusted peer: headers are stripped, identity is the client cert.
        let cert = tenon::api::Identity { user: "evil".into(), groups: vec![] };
        let mut h = hyper::HeaderMap::new();
        ins(&mut h, "x-remote-user", "evil");
        ins(&mut h, "x-remote-group", "system:masters");
        let id = tenon::authn::authenticate(&mut h, None, Some(&cert)).unwrap();
        assert_eq!(
            (id.user.as_str(), &id.groups),
            ("evil", &Vec::new()),
            "untrusted peer's headers honored"
        );

        // Trusted proxy: (bob, dev) is honored.
        let mut h = hyper::HeaderMap::new();
        ins(&mut h, "x-remote-user", "bob");
        ins(&mut h, "x-remote-group", "dev");
        let id = tenon::authn::authenticate(&mut h, Some(&proxy), None).unwrap();
        assert_eq!(
            (id.user.as_str(), &id.groups),
            ("k8s:bob", &vec!["k8s:dev".to_string()]),
            "trusted proxy's headers ignored"
        );

        // Extra headers: X-Remote-Foo is ignored; X-Remote-Extra-* is stripped.
        let mut h = hyper::HeaderMap::new();
        ins(&mut h, "x-remote-user", "bob");
        ins(&mut h, "x-remote-group", "dev");
        ins(&mut h, "x-remote-foo", "bar");
        ins(&mut h, "x-remote-extra-scope", "s");
        let id = tenon::authn::authenticate(&mut h, Some(&proxy), None).unwrap();
        assert_eq!((id.user.as_str(), &id.groups), ("k8s:bob", &vec!["k8s:dev".to_string()]));
        let keys: Vec<_> = h.keys().map(|k| k.as_str()).collect();
        assert!(keys.is_empty());

        let mut h = hyper::HeaderMap::new();
        ins(&mut h, "x-remote-user", "system:admin");
        ins(&mut h, "x-remote-group", "system:masters");
        let id = proxy.identity(&h).unwrap();
        assert_eq!(id.groups, ["k8s:system:masters"]);
        h.append("x-remote-user", "second".parse().unwrap());
        assert!(tenon::authn::authenticate(&mut h, Some(&proxy), Some(&cert)).is_none());

        // Aggregators always send the implied group system:authenticated; it is ignored.
        let mut h = hyper::HeaderMap::new();
        ins(&mut h, "x-remote-user", "bob");
        for g in ["system:authenticated", "dev"] {
            h.append(
                hyper::header::HeaderName::from_static("x-remote-group"),
                hyper::header::HeaderValue::from_static(g),
            );
        }
        let id = tenon::authn::authenticate(&mut h, Some(&proxy), None).unwrap();
        assert_eq!(
            (id.user.as_str(), &id.groups),
            ("k8s:bob", &vec!["k8s:dev".to_string()]),
            "system:authenticated was not ignored"
        );

        let mut h = hyper::HeaderMap::new();
        ins(&mut h, "x-remote-user", "system:serviceaccount:ns:sa");
        ins(&mut h, "x-remote-group", "system:serviceaccounts");
        let id = tenon::authn::authenticate(&mut h, Some(&proxy), None).unwrap();
        assert_eq!(
            (id.user.as_str(), &id.groups),
            ("k8s:system:serviceaccount:ns:sa", &vec!["k8s:system:serviceaccounts".to_string()])
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

mod net {
    //! Loopback tests for the mTLS frame transport. Certs are generated with the `openssl` CLI
    //! A CA, then ECDSA leaf certs with SAN `DNS:tenon`.

    use crate::port as free_port;
    use crate::tls::*;

    use bytes::Bytes;
    use std::collections::HashMap;
    use std::io;
    use std::net::SocketAddr;
    use std::path::Path;
    use std::sync::Arc;
    use std::time::Duration;
    use tenon::net::{Auth, MAX_FRAME, Net, Role, Tls};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::mpsc;

    async fn start_retry(
        d: &Path,
        id: u32,
        cert: &str,
        port: u16,
        peers: &[(u32, u16)],
    ) -> (Net, mpsc::Receiver<(u32, Bytes)>) {
        let peers: Vec<_> = peers.iter().map(|&(id, p)| (id, p, Role::Node)).collect();
        start_roles_retry(d, id, cert, port, &peers).await
    }

    async fn start_roles(
        d: &Path,
        id: u32,
        cert: &str,
        port: u16,
        peers: &[(u32, u16, Role)],
    ) -> io::Result<(Net, mpsc::Receiver<(u32, Bytes)>)> {
        let path = |f: &str| d.join(f).to_str().unwrap().to_string();
        let tls = Tls {
            cert: path(&format!("{cert}.crt")),
            key: path(&format!("{cert}.key")),
            ca: path("ca.crt"),
        };
        let peers = peers
            .iter()
            .map(|&(id, p, r)| (id, (r, format!("localhost:{p}")))) // resolved per connect
            .collect::<HashMap<_, _>>();
        Net::start(id, SocketAddr::from(([127, 0, 0, 1], port)), peers, Auth::Tls(tls), false).await
    }

    async fn start_roles_retry(
        d: &Path,
        id: u32,
        cert: &str,
        port: u16,
        peers: &[(u32, u16, Role)],
    ) -> (Net, mpsc::Receiver<(u32, Bytes)>) {
        for _ in 0..100 {
            if let Ok(v) = start_roles(d, id, cert, port, peers).await {
                return v;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("could not bind 127.0.0.1:{port}");
    }

    async fn recv(rx: &mut mpsc::Receiver<(u32, Bytes)>) -> Option<(u32, Bytes)> {
        tokio::time::timeout(Duration::from_secs(5), rx.recv()).await.ok().flatten()
    }

    async fn quiet(rx: &mut mpsc::Receiver<(u32, Bytes)>, d: Duration) -> bool {
        tokio::time::timeout(d, rx.recv()).await.is_err()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn three_peers_exchange() {
        let d = dir("exchange");
        ca(&d, "ca");
        for id in 1..=3 {
            cert(&d, "ca", &format!("n{id}"), &format!("tenon:node:{id}"));
        }
        let p = [free_port(), free_port(), free_port()];
        let mut n = Vec::new();
        for (i, id) in (1u32..=3).enumerate() {
            let peers: Vec<_> =
                (1u32..=3).filter(|x| *x != id).map(|x| (x, p[x as usize - 1])).collect();
            n.push(start_retry(&d, id, &format!("n{id}"), p[i], &peers).await);
        }

        assert!(n[0].0.send(2, Bytes::from_static(b"one->two")));
        assert!(n[0].0.send(3, Bytes::from_static(b"one->three")));
        assert!(n[1].0.send(3, Bytes::from_static(b"two->three")));
        assert!(!n[0].0.send(99, Bytes::from_static(b"nobody")));

        let (from, f) = recv(&mut n[1].1).await.unwrap();
        assert_eq!((from, &f[..]), (1, &b"one->two"[..]));
        let mut three = Vec::new();
        for _ in 0..2 {
            three.push(recv(&mut n[2].1).await.unwrap());
        }
        three.sort();
        assert_eq!(
            three,
            vec![(1, Bytes::from_static(b"one->three")), (2, Bytes::from_static(b"two->three")),]
        );
        assert!(quiet(&mut n[0].1, Duration::from_millis(200)).await);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A fast path sees only authenticated frames, in peer order. A connection established before
    /// it was installed switches to it once the frames it queued raw were consumed. A reconnect of
    /// the same peer captures the handler and claims only its fast frames.
    #[tokio::test(flavor = "multi_thread")]
    async fn held_frames_stall_only_their_own_peer() {
        let d = dir("budget");
        ca(&d, "ca");
        for id in 1..=3 {
            cert(&d, "ca", &format!("n{id}"), &format!("tenon:node:{id}"));
        }
        let p = [free_port(), free_port(), free_port()];
        let (n2, mut r2) = start_retry(&d, 2, "n2", p[1], &[(1, p[0]), (3, p[2])]).await;
        let (tx, mut direct) = mpsc::unbounded_channel();
        n2.intercept(move |id, b| {
            tx.send((id, b.clone())).unwrap();
            id == 1
        });
        let (n1, _r1) = start_retry(&d, 1, "n1", p[0], &[(2, p[1])]).await;
        let (n3, _r3) = start_retry(&d, 3, "n3", p[2], &[(2, p[1])]).await;
        // Peer 1's held frames use up its whole budget: its third frame waits for them...
        let big = Bytes::from(vec![7u8; 25 << 20]);
        let mut held = vec![];
        for _ in 0..2 {
            assert!(n1.send(2, big.clone()));
            let f = tokio::time::timeout(Duration::from_secs(5), direct.recv()).await;
            held.push(f.unwrap().unwrap());
        }
        assert!(n1.send(2, big.clone()));
        // ...while peer 3 is unaffected.
        assert!(n3.send(2, Bytes::from_static(b"three")));
        let (id, f) =
            tokio::time::timeout(Duration::from_secs(5), direct.recv()).await.unwrap().unwrap();
        assert_eq!((id, &f[..]), (3, &b"three"[..]));
        assert_eq!(recv(&mut r2).await.unwrap(), (3, Bytes::from_static(b"three")));
        assert!(tokio::time::timeout(Duration::from_millis(300), direct.recv()).await.is_err());
        // Consuming them frees it.
        drop(held);
        let (id, f) =
            tokio::time::timeout(Duration::from_secs(5), direct.recv()).await.unwrap().unwrap();
        assert_eq!((id, f.len()), (1, big.len()));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn intercept_claims_frames_without_duplicating_them() {
        let d = dir("intercept");
        ca(&d, "ca");
        cert(&d, "ca", "n1", "tenon:node:1");
        cert(&d, "ca", "n2", "tenon:node:2");
        let (p1, p2) = (free_port(), free_port());
        let (n1, _r1) = start_retry(&d, 1, "n1", p1, &[(2, p2)]).await;
        let (n2, mut r2) = start_retry(&d, 2, "n2", p2, &[(1, p1)]).await;
        assert!(n1.send(2, Bytes::from_static(b"before")));
        let before = recv(&mut r2).await.unwrap().1;
        assert_eq!(before, b"before"[..]);
        let (tx, mut direct) = mpsc::unbounded_channel();
        n2.intercept(move |id, b| {
            assert_eq!(id, 1);
            if b.starts_with(b"fast") {
                tx.send(Bytes::copy_from_slice(b)).unwrap();
                true
            } else {
                false
            }
        });
        // Until the pre-install frame is released, even a fast frame must go through the queue.
        assert!(n1.send(2, Bytes::from_static(b"fast0")));
        assert_eq!(recv(&mut r2).await.unwrap().1, b"fast0"[..]);
        drop(before);
        // Its earlier frames consumed, the established connection can now claim fast frames.
        assert!(n1.send_all(
            2,
            vec![
                Bytes::from_static(b"fast1"),
                Bytes::from_static(b"slow1"),
                Bytes::from_static(b"fast2"),
                Bytes::from_static(b"slow2"),
            ]
        ));
        for expected in [b"slow1", b"slow2"] {
            assert_eq!(recv(&mut r2).await.unwrap().1, expected[..]);
        }
        for expected in [b"fast1", b"fast2"] {
            let got =
                tokio::time::timeout(Duration::from_secs(5), direct.recv()).await.unwrap().unwrap();
            assert_eq!(got, expected[..]);
        }

        // Remove and re-add the same peer: the replacement connection captures the handler.
        n2.set_peers(2, std::iter::empty::<(u32, &str)>());
        n1.set_peers(1, std::iter::empty::<(u32, &str)>());
        let (a1, a2) = (format!("127.0.0.1:{p1}"), format!("127.0.0.1:{p2}"));
        n2.set_peers(2, vec![(1, a1.as_str())].into_iter());
        n1.set_peers(1, vec![(2, a2.as_str())].into_iter());
        assert!(n1.send_all(
            2,
            vec![
                Bytes::from_static(b"fast1"),
                Bytes::from_static(b"slow1"),
                Bytes::from_static(b"fast2"),
                Bytes::from_static(b"slow2"),
                Bytes::from_static(b"fast3"),
            ]
        ));
        for expected in [b"slow1", b"slow2"] {
            assert_eq!(recv(&mut r2).await.unwrap().1, expected[..]);
        }
        for expected in [b"fast1", b"fast2", b"fast3"] {
            let got =
                tokio::time::timeout(Duration::from_secs(5), direct.recv()).await.unwrap().unwrap();
            assert_eq!(got, expected[..]);
        }
        assert!(quiet(&mut r2, Duration::from_millis(200)).await);
        assert!(tokio::time::timeout(Duration::from_millis(200), direct.recv()).await.is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Dropping the raw receiver stops the reader before the fast path: new frames must not be
    /// decoded and dispatched behind a data-only consumer's back, even with `Net` retained.
    #[tokio::test(flavor = "multi_thread")]
    async fn dropped_receiver_stops_intercept_before_new_frames() {
        let d = dir("intercept-drop");
        ca(&d, "ca");
        cert(&d, "ca", "n1", "tenon:node:1");
        cert(&d, "ca", "n2", "tenon:node:2");
        let (p1, p2) = (free_port(), free_port());
        let (n2, r2) = start_retry(&d, 2, "n2", p2, &[(1, p1)]).await;
        let (tx, mut seen) = mpsc::unbounded_channel();
        n2.intercept(move |id, b| {
            tx.send((id, Bytes::copy_from_slice(b))).unwrap();
            true // data-only: no frame ever touches the raw receiver
        });
        let (n1, _r1) = start_retry(&d, 1, "n1", p1, &[(2, p2)]).await;
        assert!(n1.send(2, Bytes::from_static(b"before")));
        assert_eq!(seen.recv().await.unwrap(), (1, Bytes::from_static(b"before")));

        drop(r2);
        // Keep `n2` (and so the connection) up; only the raw consumer is gone.
        for i in 0..8u8 {
            assert!(n1.send(2, Bytes::from(vec![i; 16])));
        }
        assert!(
            tokio::time::timeout(Duration::from_secs(1), seen.recv()).await.is_err(),
            "intercept ran after the raw receiver was dropped"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn reconnects_after_restart() {
        let d = dir("restart");
        ca(&d, "ca");
        cert(&d, "ca", "n1", "tenon:node:1");
        cert(&d, "ca", "n2", "tenon:node:2");
        let (p1, p2) = (free_port(), free_port());
        let (n1, _r1) = start_retry(&d, 1, "n1", p1, &[(2, p2)]).await;
        let (n2, mut r2) = start_retry(&d, 2, "n2", p2, &[(1, p1)]).await;
        assert!(n1.send(2, Bytes::from_static(b"before")));
        assert_eq!(recv(&mut r2).await.unwrap(), (1, Bytes::from_static(b"before")));

        drop(n2);
        drop(r2);
        tokio::time::sleep(Duration::from_millis(100)).await;
        let (_n2, mut r2) = start_retry(&d, 2, "n2", p2, &[(1, p1)]).await;
        assert!(quiet(&mut r2, Duration::from_millis(100)).await);

        // The old connection's FIN was noticed while idle: the first send goes on a fresh one.
        assert!(n1.send(2, Bytes::from_static(b"after")));
        assert_eq!(recv(&mut r2).await.unwrap(), (1, Bytes::from_static(b"after")));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A burst of cold dials can exceed the listener's handshake slots. The receiver
    /// reports the refusal, the sender reports the failed dial and retries its queued frame.
    #[tokio::test]
    async fn handshake_pressure_is_visible_and_retried() {
        let d = dir("handshake-pressure");
        ca(&d, "ca");
        cert(&d, "ca", "node", "tenon:node:*");
        let (p1, p2) = (free_port(), free_port());
        let (n1, _r1) = start_retry(&d, 1, "node", p1, &[(2, p2)]).await;
        let (_n2, mut r2) = start_retry(&d, 2, "node", p2, &[(1, p1)]).await;
        let mut held = Vec::new();
        for _ in 0..64 {
            held.push(tokio::net::TcpStream::connect(("127.0.0.1", p2)).await.unwrap());
        }
        let count = |key: &str| tenon::stats::json()["mesh"][key].as_u64().unwrap();
        let (full, failed) = (count("handshake_full"), count("dial_failures"));
        assert!(n1.send(2, Bytes::from_static(b"queued")));
        tokio::time::timeout(Duration::from_secs(3), async {
            while count("handshake_full") == full || count("dial_failures") == failed {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        drop(held);
        assert_eq!(recv(&mut r2).await.unwrap(), (1, Bytes::from_static(b"queued")));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A reconnect must not throw away frames that were queued while the peer was unreachable:
    /// a lost `Forward`/`Reply` is not retransmitted and stalls its client for `WRITE_TIMEOUT`.
    #[tokio::test(flavor = "multi_thread")]
    async fn queued_frames_survive_connect_failures() {
        let d = dir("nodrain");
        ca(&d, "ca");
        cert(&d, "ca", "n1", "tenon:node:1");
        cert(&d, "ca", "n2", "tenon:node:2");
        let (p1, p2) = (free_port(), free_port());
        let (n1, _r1) = start_retry(&d, 1, "n1", p1, &[(2, p2)]).await;
        for i in 0..5u8 {
            assert!(n1.send(2, Bytes::from(vec![i; 1024])));
            tokio::time::sleep(Duration::from_millis(80)).await;
        }
        // Several dials to the free port have failed by now (the old code drained the queue on each).
        tokio::time::sleep(Duration::from_millis(300)).await;
        let (_n2, mut r2) = start_retry(&d, 2, "n2", p2, &[(1, p1)]).await;
        for i in 0..5u8 {
            let (from, f) = recv(&mut r2).await.unwrap();
            assert_eq!((from, &f[..]), (1, &vec![i; 1024][..]));
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn peer_identity_must_match_configuration() {
        let d = dir("peer-identity");
        ca(&d, "ca");
        ca(&d, "other");
        cert(&d, "ca", "n1", "tenon:node:1");
        for (issuer, name, cn) in [
            ("ca", "wrong-id", "tenon:node:99"),
            ("ca", "wrong-role", "tenon:coordinator:2"),
            ("ca", "user", "alice"),
            ("other", "wrong-ca", "tenon:node:2"),
        ] {
            cert(&d, issuer, name, cn);
            let (p1, p2) = (free_port(), free_port());
            let (n1, mut r1) = start_retry(&d, 1, "n1", p1, &[(2, p2)]).await;
            let (n2, mut r2) = start_retry(&d, 2, name, p2, &[(1, p1)]).await;
            for _ in 0..10 {
                assert!(n1.send(2, Bytes::from_static(b"nope")));
                assert!(n2.send(1, Bytes::from_static(b"nope")));
            }
            let timeout = Duration::from_secs(1);
            let (a, b) = tokio::join!(quiet(&mut r1, timeout), quiet(&mut r2, timeout));
            assert!(a && b, "{name}");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn oversized_frame_drops_connection() {
        let d = dir("oversize");
        ca(&d, "ca");
        cert(&d, "ca", "n1", "tenon:node:1");
        cert(&d, "ca", "n2", "tenon:node:2");
        let (p1, p2) = (free_port(), free_port());
        let (n1, _r1) = start_retry(&d, 1, "n1", p1, &[(2, p2)]).await;
        let (_n2, mut r2) = start_retry(&d, 2, "n2", p2, &[(1, p1)]).await;

        // A well-behaved `Net` will not queue a frame over `OUT`, so send the oversized header as a
        // raw authenticated node 1 to reach the reader's own `MAX_FRAME` check.
        let tls = Tls {
            cert: d.join("n1.crt").to_str().unwrap().into(),
            key: d.join("n1.key").to_str().unwrap().into(),
            ca: d.join("ca.crt").to_str().unwrap().into(),
        };
        let cfg = tokio_rustls::TlsConnector::from(Arc::new(tls.client().unwrap()));
        let name = rustls::pki_types::ServerName::try_from("tenon").unwrap();
        let tcp = tokio::net::TcpStream::connect(format!("localhost:{p2}")).await.unwrap();
        let mut raw = cfg.connect(name, tcp).await.unwrap();
        raw.write_all(&1u32.to_be_bytes()).await.unwrap();
        let mut id = [0u8; 4];
        raw.read_exact(&mut id).await.unwrap();
        assert_eq!(u32::from_be_bytes(id), 2);
        raw.write_all(&((MAX_FRAME + 1) as u32).to_be_bytes()).await.unwrap();
        raw.flush().await.unwrap();
        // The reader closes on the header alone; wait for that before the reconnect below.
        match tokio::time::timeout(Duration::from_secs(5), raw.read(&mut [0u8; 1])).await.unwrap() {
            Ok(0) | Err(_) => {}
            Ok(n) => panic!("oversized frame accepted ({n} bytes)"),
        }
        assert!(quiet(&mut r2, Duration::from_millis(100)).await);

        // The oversized header made the reader close; the next sends reconnect and get through.
        let mut got = None;
        for _ in 0..100 {
            assert!(n1.send(2, Bytes::from_static(b"small")));
            if let Ok(Some(f)) = tokio::time::timeout(Duration::from_millis(50), r2.recv()).await {
                got = Some(f);
                break;
            }
        }
        assert_eq!(got.unwrap(), (1, Bytes::from_static(b"small")));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A node started with another node's certificate must not join as that node.
    #[test]
    fn check_id_requires_own_role_and_id() {
        let d = dir("checkid");
        ca(&d, "ca");
        cert(&d, "ca", "n1", "tenon:node:1");
        let tls = Tls {
            cert: format!("{}/n1.crt", d.display()),
            key: format!("{}/n1.key", d.display()),
            ca: format!("{}/ca.crt", d.display()),
        };
        assert!(tls.check_id(Role::Node, 1).is_ok());
        assert!(tls.check_id(Role::Node, 2).is_err());
        assert!(tls.check_id(Role::Coordinator, 1).is_err());
        cert(&d, "ca", "any", "tenon:node:*");
        let tls = Tls { cert: format!("{}/any.crt", d.display()), ..tls };
        assert!(tls.check_id(Role::Node, 7).is_ok());
        assert!(tls.check_id(Role::Coordinator, 7).is_err());
    }

    /// A role-wide certificate covers whatever id its holder names;
    /// an exact one only its own; and a dialer accepts only the id it expects at that address.
    #[tokio::test(flavor = "multi_thread")]
    async fn role_wide_certs_name_their_id() {
        let d = dir("role-wide");
        ca(&d, "ca");
        cert(&d, "ca", "any", "tenon:node:*");
        cert(&d, "ca", "n3", "tenon:node:3");
        let p = [free_port(), free_port(), free_port()];
        let all = [(1, p[0]), (2, p[1]), (4, p[2])];
        let (n1, mut r1) = start_retry(&d, 1, "any", p[0], &all[1..]).await;
        let (n2, mut r2) = start_retry(&d, 2, "any", p[1], &all[..1]).await;
        assert!(n1.send(2, Bytes::from_static(b"hi")));
        assert_eq!(recv(&mut r2).await.unwrap(), (1, Bytes::from_static(b"hi")));
        assert!(n2.send(1, Bytes::from_static(b"yo")));
        assert_eq!(recv(&mut r1).await.unwrap(), (2, Bytes::from_static(b"yo")));
        // Node 3's certificate claiming id 4: node 1 rejects it, and its sends to 4 go nowhere.
        let (n4, mut r4) = start_retry(&d, 4, "n3", p[2], &all[..1]).await;
        for _ in 0..10 {
            n4.send(1, Bytes::from_static(b"i am 4"));
            n1.send(4, Bytes::from_static(b"to 4"));
        }
        assert!(quiet(&mut r1, Duration::from_secs(1)).await);
        assert!(quiet(&mut r4, Duration::from_millis(100)).await);
        // Node 2's address now answers as node 5: node 1's frames for 2 are not delivered to it.
        drop((n2, r2));
        let (_n5, mut r5) = start_retry(&d, 5, "any", p[1], &all[..1]).await;
        for _ in 0..10 {
            n1.send(2, Bytes::from_static(b"to 2"));
        }
        assert!(quiet(&mut r5, Duration::from_secs(1)).await);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// `set_peers` follows the cluster state: it adds and removes node peers, never dials itself,
    /// and leaves every coordinator peer (and its role) alone — the node peer list carries nodes.
    #[tokio::test(flavor = "multi_thread")]
    async fn set_peers_adds_removes_and_keeps_coordinators() {
        let d = dir("setpeers");
        ca(&d, "ca");
        cert(&d, "ca", "n1", "tenon:node:1");
        cert(&d, "ca", "n2", "tenon:node:2");
        cert(&d, "ca", "n3", "tenon:node:3");
        cert(&d, "ca", "c4", "tenon:coordinator:4");
        let (p1, p2, p3, p4) = (free_port(), free_port(), free_port(), free_port());
        let (n1, _r1) =
            start_roles_retry(&d, 1, "n1", p1, &[(2, p2, Role::Node), (4, p4, Role::Coordinator)])
                .await;
        let (_n2, mut r2) = start_retry(&d, 2, "n2", p2, &[(1, p1)]).await;
        let (_n3, mut r3) = start_retry(&d, 3, "n3", p3, &[(1, p1)]).await;
        let (_c4, mut r4) = start_roles_retry(&d, 4, "c4", p4, &[(1, p1, Role::Node)]).await;

        let (a1, a2, a4) =
            (format!("127.0.0.1:{p1}"), format!("127.0.0.1:{p2}"), format!("127.0.0.1:{p4}"));
        // Even when a coordinator's address appears in the node list, its role is not changed.
        let list = [(1, a1.as_str()), (2, a2.as_str()), (4, a4.as_str())];
        n1.set_peers(1, list.into_iter());
        assert!(!n1.send(1, Bytes::from_static(b"self")), "dialed itself");
        assert!(n1.send(4, Bytes::from_static(b"coord")));
        assert!(n1.send(2, Bytes::from_static(b"node")));
        assert_eq!(recv(&mut r4).await.unwrap(), (1, Bytes::from_static(b"coord")));
        assert_eq!(recv(&mut r2).await.unwrap(), (1, Bytes::from_static(b"node")));

        // Node 2 leaves the state and node 3 joins: only the listed node peers are kept.
        let a3 = format!("127.0.0.1:{p3}");
        n1.set_peers(1, vec![(3, a3.as_str())].into_iter());
        assert!(!n1.send(2, Bytes::from_static(b"gone")), "removed peer kept");
        assert!(n1.send(3, Bytes::from_static(b"new")));
        assert_eq!(recv(&mut r3).await.unwrap(), (1, Bytes::from_static(b"new")));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// An unchanged peer address in a repeated `set_peers` must not replace (and so drain) that
    /// peer's outbound queue: a `Forward`/`Reply` queued while the peer was down would be lost.
    #[tokio::test(flavor = "multi_thread")]
    async fn set_peers_keeps_the_queue_of_an_unchanged_peer() {
        let d = dir("setpeers-q");
        ca(&d, "ca");
        cert(&d, "ca", "n1", "tenon:node:1");
        cert(&d, "ca", "n2", "tenon:node:2");
        let (p1, p2) = (free_port(), free_port());
        let (n1, _r1) = start_retry(&d, 1, "n1", p1, &[(2, p2)]).await;
        assert!(n1.send(2, Bytes::from_static(b"queued")));
        let a = format!("localhost:{p2}");
        for _ in 0..5 {
            n1.set_peers(1, vec![(2, a.as_str())].into_iter());
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let (_n2, mut r2) = start_retry(&d, 2, "n2", p2, &[(1, p1)]).await;
        assert_eq!(recv(&mut r2).await.unwrap(), (1, Bytes::from_static(b"queued")));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A one-core node with its 4096 peer reads in flight answers the next one 429 at once
    /// instead of dropping it, but still admits a scan: point reads and scans have their own budgets.
    /// Its coordinator is down, so the node has no state and every admitted Read waits `RETRY` in
    /// `st`, holding its task.
    #[tokio::test(flavor = "multi_thread")]
    async fn peer_read_over_task_limit_gets_429() {
        use tenon::repl::{decode, encode, host::Frame};
        let d = dir("peer-tasks");
        ca(&d, "ca");
        cert(&d, "ca", "n1", "tenon:node:1");
        cert(&d, "ca", "n2", "tenon:node:2");
        let (p1, p2, pc) = (free_port(), free_port(), free_port());
        let peers = [(2, p2, Role::Node), (0, pc, Role::Coordinator)];
        let n1 = start_roles_retry(&d, 1, "n1", p1, &peers).await;
        let cfg = tenon::node::Config {
            id: 1,
            data: vec![],
            retention: Duration::from_secs(3600),
            cores: 1,
            coords: vec![(0, format!("127.0.0.1:{pc}"))],
            disks: vec![],
        };
        let store = tenon::node::Store::start(cfg, Some(n1)).unwrap();
        let (n2, mut r2) = start_retry(&d, 2, "n2", p2, &[(1, p1)]).await;
        for id in 1..=4097 {
            assert!(n2.send(1, encode(&Frame::Read { id, keys: vec![] })));
        }
        // Admitted (no state is needed to reject its short range at once): not a 429.
        let scan = Frame::Scan { id: 5000, e: 0, from: vec![], to: vec![], limit: 1 };
        assert!(n2.send(1, encode(&scan)));
        // Refusals are sent in arrival order: 4097 first means 1..=4096 were admitted.
        let (from, f) = recv(&mut r2).await.unwrap();
        match decode(&f) {
            Some(Frame::Rows { id: 4097, result: Err(e), .. }) => {
                assert_eq!((from, e.code), (1, 429));
                assert!(e.message.contains("4096 forwarded reads"), "{}", e.message);
            }
            f => panic!("{f:?}"),
        }
        match decode(&recv(&mut r2).await.unwrap().1) {
            Some(Frame::Rows { id: 5000, result: Err(e), .. }) => {
                assert_eq!(e.code, 400, "{}", e.message)
            }
            f => panic!("{f:?}"),
        }
        store.shutdown().await;
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A peer `Read` takes the Store's fast path end to end: the Net reader captures the installed
    /// handler, dispatches the frame to a core task, and its `Rows` reply comes back over the mesh.
    #[tokio::test(flavor = "multi_thread")]
    async fn peer_read_takes_store_fast_path() {
        use tenon::repl::{decode, encode, host::Frame};
        let d = dir("peer-fast");
        ca(&d, "ca");
        cert(&d, "ca", "n1", "tenon:node:1");
        cert(&d, "ca", "n2", "tenon:node:2");
        let (p1, p2, pc) = (free_port(), free_port(), free_port());
        let peers = [(2, p2, Role::Node), (0, pc, Role::Coordinator)];
        let n1 = start_roles_retry(&d, 1, "n1", p1, &peers).await;
        let cfg = tenon::node::Config {
            id: 1,
            data: vec![],
            retention: Duration::from_secs(3600),
            cores: 1,
            coords: vec![(0, format!("127.0.0.1:{pc}"))],
            disks: vec![],
        };
        let store = tenon::node::Store::start(cfg, Some(n1)).unwrap();
        let (n2, mut r2) = start_retry(&d, 2, "n2", p2, &[(1, p1)]).await;
        // A short key is refused by `serve` before it reaches a core, so no cluster state is needed.
        assert!(n2.send(1, encode(&Frame::Read { id: 41, keys: vec![vec![0]] })));
        let (from, f) = recv(&mut r2).await.unwrap();
        assert_eq!(from, 1);
        match decode(&f) {
            Some(Frame::Rows { id: 41, result: Err(e), .. }) => assert_eq!(e.code, 400),
            f => panic!("{f:?}"),
        }
        assert!(quiet(&mut r2, Duration::from_millis(100)).await);
        store.shutdown().await;
        let _ = std::fs::remove_dir_all(&d);
    }

    /// `shutdown` stops the node even while another `Store` clone is held; dropping that clone
    /// afterwards must not wait on the already stopped router or cores.
    #[tokio::test(flavor = "multi_thread")]
    async fn shutdown_stops_with_a_held_store_clone() {
        let store = tenon::node::Store::spawn(None, Duration::from_secs(3600));
        let held = store.clone();
        store.shutdown().await;
        drop(store);
        drop(held);
    }

    /// Production path for position coalescing: four cores each lead groups of a 16-group state and
    /// poll `Position`; the router must rewrite every poll, across cores, to one `PUSH` per
    /// `POSITION_GAP` per coordinator. A fake raw coordinator answers `Epoch` (which goes direct)
    /// and `Position` (through the router), and the merged stream must reach the pushed rev, proving
    /// the one `Pos(PUSH)` was fanned out to every core.
    #[tokio::test(flavor = "multi_thread")]
    async fn position_polls_coalesce_across_cores_to_push() {
        use std::collections::HashSet;
        use tenon::node::{Config, Store};
        use tenon::repl::coord::{self, ClusterState, Epoch, Group, Msg as C, NodeInfo, Seq};
        use tenon::repl::host::REQ_SHIFT;
        use tenon::repl::{decode, encode};

        let d = dir("position-coalesce");
        ca(&d, "ca");
        cert(&d, "ca", "n1", "tenon:node:1");
        cert(&d, "ca", "c0", "tenon:coordinator:0");
        let (p1, pc) = (free_port(), free_port());
        // The coordinator first, so the node's lazy dial and its replies have a peer.
        let (coord, mut from_node) =
            start_roles_retry(&d, 0, "c0", pc, &[(1, p1, Role::Node)]).await;
        let (n1, raw) = start_roles_retry(&d, 1, "n1", p1, &[(0, pc, Role::Coordinator)]).await;

        let cfg = Config {
            id: 1,
            data: vec![],
            retention: Duration::from_secs(3600),
            cores: 4,
            coords: vec![(0, format!("127.0.0.1:{pc}"))],
            disks: vec![],
        };
        let store = Store::start(cfg, Some((n1, raw))).unwrap();

        let n = 16u32;
        let ranges = (0..n as u128).map(|g| (((g << 64) / n as u128) as u64, g as u32)).collect();
        let st = ClusterState {
            version: 1,
            nodes: [(1, NodeInfo { addr: format!("127.0.0.1:{p1}"), ..Default::default() })].into(),
            groups: (0..n)
                .map(|g| Group {
                    members: vec![1],
                    prev: vec![],
                    new: vec![],
                    leader: 1,
                    bal: 1,
                    home: g,
                    void: (0, 0),
                    skip: (0, 0),
                    lo: 0,
                })
                .collect(),
            seq: Seq { ep: 1, owner: 0, res: 10000 },
            cut: [0; 2],
            topo: vec![Epoch { e: 1, ranges }],
        };
        assert!(coord.send(1, encode(&C::State(st))));

        // Phase 1: every core's groups establish. `Epoch` is sent directly over the mesh and its
        // encoded request names the group, so 16 distinct ids mean all four cores lead groups.
        // Position polls take the router; the first must already be rewritten to `PUSH`.
        let mut epochs = HashSet::new();
        let mut saw_push = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while (epochs.len() < n as usize || !saw_push) && tokio::time::Instant::now() < deadline {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            let Ok(Some((from, b))) =
                tokio::time::timeout(left.min(Duration::from_millis(500)), from_node.recv()).await
            else {
                continue;
            };
            assert_eq!(from, 1);
            let Some(m) = decode::<C>(&b) else { continue };
            match m {
                C::Epoch { req } => {
                    epochs.insert((req >> REQ_SHIFT) as u32);
                    assert!(coord.send(1, encode(&C::Ep { req, ep: 1 })));
                }
                C::Position { req } => {
                    assert_eq!(req, coord::PUSH, "a Position poll bypassed the router");
                    saw_push = true;
                    assert!(coord.send(1, encode(&C::Pos { req, ep: 1, rev: 7 })));
                }
                // Heartbeats (and anything else) need no answer.
                _ => {}
            }
        }
        assert_eq!(epochs, (0..n).collect::<HashSet<_>>(), "not every core's groups polled");

        // Phase 2: ~250 ms after establishment every core keeps polling. Only the count is
        // asserted: TCP may deliver the coalesced frames in batches. At one `PUSH` per 10 ms
        // router gap there are ~25, so >30 means some polls bypassed the gate.
        let mut pushes = 0;
        let until = tokio::time::Instant::now() + Duration::from_millis(250);
        while tokio::time::Instant::now() < until {
            let left = until.saturating_duration_since(tokio::time::Instant::now());
            let Ok(Some((from, b))) = tokio::time::timeout(left, from_node.recv()).await else {
                continue;
            };
            assert_eq!(from, 1);
            let Some(m) = decode::<C>(&b) else { continue };
            match m {
                C::Epoch { req } => {
                    assert!(coord.send(1, encode(&C::Ep { req, ep: 1 })));
                }
                C::Position { req } => {
                    assert_eq!(req, coord::PUSH, "a Position poll bypassed the router");
                    pushes += 1;
                    assert!(coord.send(1, encode(&C::Pos { req, ep: 1, rev: 7 })));
                }
                _ => {}
            }
        }
        assert!(
            pushes >= 2,
            "position polling stopped after establishment: {pushes} pushes in 250 ms"
        );
        assert!(
            pushes <= 30,
            "Position polls were not coalesced per coordinator: {pushes} in 250 ms"
        );

        // The pushed rev reached every core's groups and the merger published it: the coalesced
        // `Pos(PUSH)` was fanned out to all cores, with no client writes to advance the stream.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while store.latest() < 7 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(
            store.latest() >= 7,
            "pushed position did not reach the merged stream: latest {}",
            store.latest()
        );

        store.shutdown().await;
        drop(store);
        drop((coord, from_node));
        let _ = std::fs::remove_dir_all(&d);
    }
}
