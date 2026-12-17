use std::io;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;
use tokio::time::Instant;

const REFRESH: Duration = Duration::from_secs(60);

enum Source {
    Static(String),
    File(String),
    Command(Vec<String>),
}

impl Source {
    fn read(&self) -> io::Result<Arc<str>> {
        let value = match self {
            Self::Static(s) => s.clone(),
            Self::File(p) => std::fs::read_to_string(p).map_err(|e| context(p, e))?,
            Self::Command(argv) => run(argv, Duration::from_secs(30))?,
        };
        let token = value.trim();
        if token.is_empty() || !token.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(io::Error::other("expected one nonempty bearer token"));
        }
        Ok(token.into())
    }
}

/// A bearer token from a literal, a rotating file, or a command's stdout.
pub struct Token {
    source: Arc<Source>,
    cached: Mutex<(Instant, Arc<str>)>,
}

impl Token {
    /// Load once at startup. A slash distinguishes a path from a compact JWT.
    pub fn load(token: &str, command: &[String]) -> io::Result<Option<Self>> {
        let source = match command {
            [] if token.is_empty() => return Ok(None),
            [] if token.contains('/') => Source::File(token.into()),
            [] => Source::Static(token.into()),
            _ if token.is_empty() => Source::Command(command.to_vec()),
            _ => return Err(io::Error::other("both token and token_command")),
        };
        let value = source.read()?;
        Ok(Some(Self {
            source: Arc::new(source),
            cached: Mutex::new((Instant::now(), value)),
        }))
    }

    /// Refresh on demand, serializing concurrent readers. A late rejection of a
    /// previously cached token must not invalidate its replacement.
    pub async fn get(&self, stale: Option<&str>) -> io::Result<Arc<str>> {
        let mut cached = self.cached.lock().await;
        let rejected = stale == Some(&*cached.1);
        if !matches!(*self.source, Source::Static(_)) && (rejected || cached.0.elapsed() >= REFRESH)
        {
            let source = self.source.clone();
            match tokio::task::spawn_blocking(move || source.read())
                .await
                .map_err(io::Error::other)?
            {
                Ok(t) => cached.1 = t,
                Err(e) if rejected => return Err(e),
                Err(_) => {} // A periodic refresh failed; the cached token may still be valid.
            }
            cached.0 = Instant::now();
        }
        Ok(cached.1.clone())
    }
}

fn context(what: &str, e: io::Error) -> io::Error {
    io::Error::new(e.kind(), format!("{what}: {e}"))
}

/// What a command (run without a shell) prints, or an error with what it complains.
/// Killed after `timeout`. The pipes are drained while waiting, so a chatty command cannot
/// block on a full pipe and be killed for it.
pub(super) fn run(argv: &[impl AsRef<str>], timeout: Duration) -> io::Result<String> {
    let argv: Vec<&str> = argv.iter().map(|a| a.as_ref()).collect();
    let mut child = std::process::Command::new(argv[0])
        .args(&argv[1..])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| context(argv[0], e))?;
    let (mut stdout, mut stderr) = (child.stdout.take().unwrap(), child.stderr.take().unwrap());
    let out = std::thread::spawn(move || {
        let mut v = Vec::new();
        let _ = io::copy(&mut stdout, &mut v);
        v
    });
    let err = std::thread::spawn(move || {
        let mut v = Vec::new();
        let _ = io::copy(&mut stderr, &mut v);
        v
    });
    let status = wait(&mut child, timeout).map_err(|e| context(argv[0], e))?;
    let stdout = out.join().unwrap_or_default();
    let stderr = err.join().unwrap_or_default();
    if !status.success() {
        let err = String::from_utf8_lossy(&stderr);
        let err = format!("{}: {}: {}", argv[0], status, err.trim());
        return Err(io::Error::other(err));
    }
    String::from_utf8(stdout).map_err(|e| context(argv[0], io::Error::other(e)))
}

fn wait(
    child: &mut std::process::Child,
    timeout: Duration,
) -> io::Result<std::process::ExitStatus> {
    let deadline = std::time::Instant::now() + timeout;
    let error = loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) if std::time::Instant::now() >= deadline => {
                break io::Error::new(io::ErrorKind::TimedOut, "timed out");
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(10)),
            Err(e) => break e,
        }
    };
    let _ = child.kill();
    let _ = child.wait();
    Err(error)
}

#[cfg(test)]
#[path = "../tests/unit/token.rs"]
mod tests;
