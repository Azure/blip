//! Forward Tenon subresources and Blip guest requests over mutual TLS.
//! Each HTTP/1 stream owns its connection until the caller goes away.

use std::convert::Infallible;
use std::error::Error;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full, combinators::BoxBody};
use hyper::body::{Body, Frame, Incoming};
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use rustls::{ClientConfig, RootCertStore, ServerConfig, server::WebPkiClientVerifier};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::{TlsAcceptor, TlsConnector};

type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;
const WAIT: Duration = Duration::from_secs(15);

#[derive(serde::Deserialize)]
pub struct Tls {
    ca: String,
    cert: String,
    key: String,
}

impl Tls {
    fn roots(&self) -> Result<RootCertStore> {
        let mut roots = RootCertStore::empty();
        for ca in CertificateDer::pem_file_iter(&self.ca)? {
            roots.add(ca?)?;
        }
        Ok(roots)
    }

    fn chain(&self) -> Result<Vec<CertificateDer<'static>>> {
        Ok(CertificateDer::pem_file_iter(&self.cert)?.collect::<std::result::Result<_, _>>()?)
    }

    pub fn client(&self) -> Result<TlsConnector> {
        let config = ClientConfig::builder_with_provider(super::tls_provider())
            .with_safe_default_protocol_versions()?
            .with_root_certificates(self.roots()?)
            .with_client_auth_cert(self.chain()?, PrivateKeyDer::from_pem_file(&self.key)?)?;
        Ok(TlsConnector::from(Arc::new(config)))
    }

    pub fn server(&self) -> Result<TlsAcceptor> {
        let provider = super::tls_provider();
        let verifier =
            WebPkiClientVerifier::builder_with_provider(self.roots()?.into(), provider.clone());
        let config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_client_cert_verifier(verifier.build()?)
            .with_single_cert(self.chain()?, PrivateKeyDer::from_pem_file(&self.key)?)?;
        Ok(TlsAcceptor::from(Arc::new(config)))
    }
}

struct Stream(Incoming);

impl Body for Stream {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<std::result::Result<Frame<Bytes>, Infallible>>> {
        Pin::new(&mut self.0)
            .poll_frame(cx)
            .map(|frame| frame?.ok().map(Ok))
    }
}

/// Only forward the selected headers. In particular, never copy caller-supplied
/// routing, identity, hop-by-hop or message framing headers.
pub async fn forward(
    tls: &TlsConnector,
    addr: SocketAddr,
    req: Request<Bytes>,
) -> Result<Response<BoxBody<Bytes, Infallible>>> {
    let mut builder = Request::builder()
        .method(req.method())
        .uri(req.uri())
        .header("host", addr.to_string());
    for key in ["accept", "content-type"] {
        for value in req.headers().get_all(key) {
            builder = builder.header(key, value);
        }
    }
    let out = builder.body(Full::new(req.into_body()))?;
    let res = timeout(WAIT, async {
        // A load balancer may still select a draining worker. Retry only
        // refused connections, before sending any part of the request.
        let mut backoff = 25;
        let sock = loop {
            match TcpStream::connect(addr).await {
                Ok(sock) => break sock,
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused && backoff <= 400 => {
                    tokio::time::sleep(Duration::from_millis(backoff)).await;
                    backoff *= 2;
                }
                Err(e) => return Err(e.into()),
            }
        };
        sock.set_nodelay(true)?;
        let stream = tls.connect(addr.ip().into(), sock).await?;
        let (mut sender, conn) =
            hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
        tokio::spawn(conn);
        Result::Ok(sender.send_request(out).await?)
    })
    .await??;
    let mut builder = Response::builder()
        .status(res.status())
        .header("cache-control", "no-store");
    if let Some(value) = res.headers().get("content-type") {
        builder = builder.header("content-type", value);
    }
    Ok(builder.body(Stream(res.into_body()).boxed())?)
}
