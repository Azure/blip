//! A token_command or Kubernetes exec credential plugin for a workload.

#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::main(flavor = "current_thread")]
async fn main() -> std::io::Result<()> {
    use serde_json::json;

    let audience = std::env::args().nth(1).expect("usage: token AUDIENCE");
    let (token, exp) = tenon_client::identity::credential(&audience).await?;
    if std::env::var_os("KUBERNETES_EXEC_INFO").is_some() {
        let credential = json!({"apiVersion":"client.authentication.k8s.io/v1","kind":"ExecCredential",
            "status":{"token":token,"expirationTimestamp":exp}});
        println!("{credential}");
    } else {
        println!("{token}");
    }
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn main() -> std::io::Result<()> {
    Err(std::io::Error::other("workload identity requires vsock"))
}
