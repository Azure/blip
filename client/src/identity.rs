//! Request short-lived workload JWTs from Blip over vsock.
use serde_json::{Value, json};
use socket2::{Domain, SockAddr, Socket, Type};
use std::io::{self, Read, Write};
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::net::TcpStream;
use tokio::sync::watch;

const REQUEST: Duration = Duration::from_secs(10);

fn host(port: u32) -> io::Result<Socket> {
    let sock = Socket::new(Domain::VSOCK, Type::STREAM, None)?;
    sock.connect_timeout(&SockAddr::vsock(2, port), REQUEST)?;
    Ok(sock)
}

/// Request a fresh JWT for `audience`. Call again before expiry to renew.
pub async fn token(audience: &str) -> io::Result<String> {
    Ok(credential(audience).await?.0)
}

/// Request a fresh JWT and its RFC 3339 expiration timestamp.
pub async fn credential(audience: &str) -> io::Result<(String, String)> {
    let req = json!({"audience":audience});
    tokio::task::spawn_blocking(move || {
        let sock = host(29797)?;
        sock.set_read_timeout(Some(REQUEST))?;
        sock.set_write_timeout(Some(REQUEST))?;
        writeln!(&sock, "{req}")?;
        let mut body = String::new();
        (&sock).take(16384).read_to_string(&mut body)?;
        let reply: Value = serde_json::from_str(&body)?;
        let token = reply["token"].as_str();
        let exp = reply["expirationTimestamp"].as_str();
        match (token, exp) {
            (Some(token), Some(exp)) => Ok((token.into(), exp.into())),
            _ => {
                let error = reply["error"].as_str().unwrap_or("missing credential");
                Err(io::Error::other(error.to_owned()))
            }
        }
    })
    .await
    .map_err(io::Error::other)?
}

pub(crate) struct Tunnel {
    pub port: u32,
    pub bearer: watch::Receiver<(Arc<str>, SystemTime)>,
}

pub(crate) async fn stream(port: u32) -> io::Result<TcpStream> {
    let sock = tokio::task::spawn_blocking(move || host(port)).await??;
    sock.set_nonblocking(true)?;
    // Only use the stream's AsyncRead/AsyncWrite, never TCP-specific options.
    TcpStream::from_std(sock.into())
}

impl crate::Client {
    /// Connect through a raw byte tunnel on the Blip host. The guest authenticates
    /// the TLS peer itself; no DNS, guest network interface or client key is needed.
    pub fn via_vsock(
        server_name: &str,
        ca: &str,
        port: u32,
        bearer: watch::Receiver<(Arc<str>, SystemTime)>,
    ) -> io::Result<Self> {
        rustls::pki_types::ServerName::try_from(server_name).map_err(io::Error::other)?;
        if ca.is_empty() || ca.contains("://") {
            return Err(io::Error::other("expected a local CA bundle"));
        }
        let mut client = Self::new(&crate::Config {
            servers: vec![server_name.into()],
            server_name: server_name.into(),
            ca: ca.into(),
            connections: 1,
            ..Default::default()
        })?;
        Arc::get_mut(&mut client.0).unwrap().tunnel = Some(Tunnel { port, bearer });
        Ok(client)
    }
}
