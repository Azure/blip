use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use tempfile::TempDir;

// Watchers and writers move clones into threads. Keep their certificates and logs
// alive until the last user finishes, even when the test unwinds before joining.
#[derive(Clone)]
pub struct TestDir(Arc<TempDir>);

impl std::ops::Deref for TestDir {
    type Target = Path;

    fn deref(&self) -> &Path {
        self.0.path()
    }
}

impl AsRef<Path> for TestDir {
    fn as_ref(&self) -> &Path {
        self
    }
}

pub fn dir(tag: &str) -> TestDir {
    TestDir(Arc::new(TempDir::with_prefix(format!("tenon-test-{tag}-")).unwrap()))
}

pub fn sh(dir: &Path, script: &str) {
    let ok = Command::new("sh").arg("-ec").arg(script).current_dir(dir).status().unwrap();
    assert!(ok.success(), "{script}");
}

pub fn ca(dir: &Path, name: &str) {
    sh(
        dir,
        &format!(
            "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
             -keyout {name}.key -out {name}.crt -days 1 -subj /CN={name} \
             -addext basicConstraints=critical,CA:TRUE 2>/dev/null"
        ),
    );
}

/// Key + cert signed by `ca` with subject `subj` and the given extensions.
pub fn cert_with(dir: &Path, ca: &str, name: &str, subj: &str, ext: &str) {
    sh(
        dir,
        &format!(
            "openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
             -keyout {name}.key -out {name}.csr -subj '{subj}' 2>/dev/null
             printf 'basicConstraints=CA:FALSE\n{ext}\n' > {name}.ext
             openssl x509 -req -in {name}.csr -CA {ca}.crt -CAkey {ca}.key -CAcreateserial \
             -out {name}.crt -days 1 -extfile {name}.ext 2>/dev/null"
        ),
    );
}

pub fn cert(dir: &Path, ca: &str, name: &str, cn: &str) {
    cert_with(
        dir,
        ca,
        name,
        &format!("/CN={cn}"),
        "extendedKeyUsage=serverAuth,clientAuth\nsubjectAltName=DNS:tenon",
    );
}
