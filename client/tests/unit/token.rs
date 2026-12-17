use super::*;
use crate::{Client, Config, HeaderValue, tests::test_ca};

fn client(token: &str, command: &[&str]) -> io::Result<Client> {
    Client::new(&Config {
        servers: vec!["localhost:1".into()],
        ca: test_ca(),
        token: token.into(),
        token_command: command.iter().map(|s| s.to_string()).collect(),
        ..Default::default()
    })
}

async fn auth(c: &Client, stale: &str) -> Option<String> {
    let stale = HeaderValue::try_from(stale).unwrap();
    let h = c.auth(Some(&stale).filter(|s| !s.is_empty())).await;
    h.unwrap().map(|h| h.to_str().unwrap().into())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test]
async fn tunnel_uses_only_live_credentials() {
    let ca = test_ca();
    let expiry = std::time::SystemTime::now() + Duration::from_secs(60);
    let (tx, rx) = tokio::sync::watch::channel((Arc::from("one"), expiry));
    assert!(Client::via_vsock("", &ca, 29798, rx.clone()).is_err());
    assert!(Client::via_vsock("peer", "https://ca", 29798, rx.clone()).is_err());
    let client = Client::via_vsock("peer.invalid", &ca, 29798, rx).unwrap();
    client.resolve().await.unwrap();
    assert_eq!(auth(&client, "").await.as_deref(), Some("Bearer one"));
    tx.send_replace((Arc::from("two"), expiry));
    assert_eq!(
        auth(&client, "Bearer one").await.as_deref(),
        Some("Bearer two")
    );
    tx.send_replace((Arc::from("expired"), std::time::UNIX_EPOCH));
    assert!(client.auth(None).await.is_err());
    tx.send_replace((Arc::from("three"), expiry));
    drop(tx);
    assert!(client.auth(None).await.is_err());
}

#[tokio::test(start_paused = true)]
async fn rotation_refreshes_on_expiry_or_rejection_of_the_current_token() {
    let path = std::env::temp_dir().join(format!("tenon-client-token-{}", std::process::id()));
    std::fs::write(&path, "a\n").unwrap();
    let c = client(path.to_str().unwrap(), &[]).unwrap();
    std::fs::write(&path, "b").unwrap();
    assert_eq!(auth(&c, "").await.unwrap(), "Bearer a");
    assert_eq!(auth(&c, "Bearer a").await.unwrap(), "Bearer b");
    std::fs::write(&path, "c").unwrap();
    tokio::time::advance(Duration::from_secs(59)).await;
    assert_eq!(auth(&c, "Bearer a").await.unwrap(), "Bearer b");
    tokio::time::advance(Duration::from_secs(1)).await;
    assert_eq!(auth(&c, "").await.unwrap(), "Bearer c");

    // Failed periodic refreshes keep the cached token until it is rejected.
    std::fs::remove_file(path).unwrap();
    tokio::time::advance(REFRESH).await;
    assert_eq!(auth(&c, "").await.unwrap(), "Bearer c");
    assert!(
        c.auth(Some(&HeaderValue::from_static("Bearer c")))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn literal_and_command_tokens() {
    assert_eq!(auth(&client("", &[]).unwrap(), "").await, None);
    let c = client("abc", &[]).unwrap();
    assert_eq!(auth(&c, "Bearer abc").await.unwrap(), "Bearer abc");
    let c = client("", &["sh", "-c", "echo tok"]).unwrap();
    assert_eq!(auth(&c, "").await.unwrap(), "Bearer tok");
    let fail = ["sh", "-c", "echo nope >&2; exit 3"];
    let e = client("", &fail).err().unwrap();
    assert!(e.to_string().contains("nope"), "{e}");
    assert!(client("", &["true"]).is_err());
    assert!(client("abc", &["true"]).is_err());
}

#[test]
fn token_commands_are_killed_at_the_timeout() {
    let mut child = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .unwrap();
    let e = wait(&mut child, Duration::ZERO).unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::TimedOut);
    let status = child
        .try_wait()
        .unwrap()
        .expect("command survived its timeout");
    assert!(!status.success());
}
