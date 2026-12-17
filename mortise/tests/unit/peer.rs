//! Local HTTP/2 peer for tests that exercise the real Tenon clients.
use bytes::Bytes;
use http_body_util::Full;
use hyper::{Request, Response, body::Incoming, server::conn::http2, service::service_fn};
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::sync::Arc;
use tenon_client::{Client, Config};
use tokio::sync::{mpsc, oneshot};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        ServerConfig,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    },
};

type Call = (Request<Incoming>, oneshot::Sender<Response<Full<Bytes>>>);

// Run the actual clients, watches, election, interpreter and transactions.
// Only the byte transport here uses local TCP instead of the Blip tunnel.
pub(crate) async fn peer() -> (Client, Client, mpsc::Receiver<Call>) {
    let args = "req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
                -keyout /dev/stdout -subj /CN=test.invalid -days 1 \
                -addext basicConstraints=CA:FALSE -addext subjectAltName=DNS:test.invalid";
    let pem = std::process::Command::new("openssl")
        .args(args.split_whitespace())
        .output()
        .unwrap()
        .stdout;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = |aud: &str| {
        Client::new(&Config {
            server_name: "test.invalid".into(),
            servers: vec![listener.local_addr().unwrap().to_string()],
            connections: 1,
            ca: String::from_utf8(pem.clone()).unwrap(),
            token: aud.into(),
            ..Default::default()
        })
        .unwrap()
    };
    let (runtime, script) = (client("mortise-runtime"), client("mortise-script"));
    let mut tls = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from_pem_slice(&pem).unwrap()],
            PrivateKeyDer::from_pem_slice(&pem).unwrap(),
        )
        .unwrap();
    tls.alpn_protocols = vec![b"h2".to_vec()];
    let accept = TlsAcceptor::from(Arc::new(tls));
    let (tx, rx) = mpsc::channel::<Call>(32);
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let (accept, tx) = (accept.clone(), tx.clone());
            tokio::spawn(async move {
                let socket = accept.accept(sock).await.unwrap();
                let service = service_fn(move |req| {
                    let tx = tx.clone();
                    async move {
                        let (reply, rx) = oneshot::channel();
                        let _ = tx.send((req, reply)).await;
                        rx.await
                    }
                });
                let _ = http2::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(socket), service)
                    .await;
            });
        }
    });
    (runtime, script, rx)
}
