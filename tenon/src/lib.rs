#![forbid(unsafe_code)]

pub mod api;
pub mod authn;
pub mod issuer;
pub use authn::authz;

pub mod node;
pub mod obj;

pub use obj::schema;
pub mod store;

#[cfg(test)]
#[path = "../tests/sim/mod.rs"]
pub mod sim;

#[cfg(test)]
#[path = "../tests/process/tls.rs"]
mod tls;

pub mod error {
    //! Kubernetes `Status` errors.

    use serde::{Deserialize, Serialize};
    use serde_json::{Value, json};
    use std::borrow::Cow;

    /// Also the wire form of a peer's error reply (`repl::host::Frame`).
    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct ApiError {
        pub code: u16,
        pub reason: Cow<'static, str>,
        pub message: String,
        /// JSON `Status.details` (e.g. 422 causes), as text: bincode cannot decode a `Value`.
        pub details: Option<String>,
    }

    impl ApiError {
        pub fn new(code: u16, reason: &'static str, message: impl Into<String>) -> Self {
            Self { code, reason: reason.into(), message: message.into(), details: None }
        }
        pub fn bad_request(msg: impl Into<String>) -> Self {
            Self::new(400, "BadRequest", msg)
        }
        pub fn unauthorized(msg: impl Into<String>) -> Self {
            Self::new(401, "Unauthorized", msg)
        }
        pub fn forbidden(msg: impl Into<String>) -> Self {
            Self::new(403, "Forbidden", msg)
        }
        pub fn not_found(resource: &str, name: &str) -> Self {
            Self::new(404, "NotFound", format!("{resource} \"{name}\" not found"))
        }
        pub fn conflict(msg: impl Into<String>) -> Self {
            Self::new(409, "Conflict", msg)
        }
        pub fn expired(msg: impl Into<String>) -> Self {
            Self::new(410, "Expired", msg)
        }
        /// 429 (the API adds `Retry-After`), naming the limit that refused the request: clients and
        /// operators can tell an overloaded leader from this server's own inflight caps.
        pub fn too_many(why: &str) -> Self {
            Self::new(
                429,
                "TooManyRequests",
                format!("Too many requests: {why}, please try again later."),
            )
        }
        pub fn invalid(msg: impl Into<String>) -> Self {
            Self::new(422, "Invalid", msg)
        }
        /// 422 with an explicit `details.causes[0]` (field + reason), as kube's validation does.
        pub fn invalid_cause(field: &str, reason: &str, msg: impl Into<String>) -> Self {
            Self::invalid(msg).with(json!({ "causes": [{"field": field, "reason": reason}] }))
        }
        pub fn with(mut self, details: Value) -> Self {
            self.details = Some(details.to_string());
            self
        }
        pub fn unsupported_media_type(msg: impl Into<String>) -> Self {
            Self::new(415, "UnsupportedMediaType", msg)
        }
        pub fn internal(msg: impl Into<String>) -> Self {
            Self::new(500, "InternalError", msg)
        }
        pub fn status(&self) -> Value {
            json!({
                "kind": "Status",
                "apiVersion": "v1",
                "metadata": {},
                "status": "Failure",
                "message": self.message,
                "reason": self.reason,
                "code": self.code,
                "details": self.details.as_deref().and_then(|d| serde_json::from_str::<Value>(d).ok()),
            })
        }
    }

    impl std::fmt::Display for ApiError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "{}: {}", self.code, self.message)
        }
    }

    impl std::error::Error for ApiError {}
}

pub mod stats {
    //! Process-wide counters, served by `/tenon/admin/stats` (system:masters only): where a node's
    //! time goes, to measure before tuning.

    use serde_json::{Value, json};
    use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
    use std::time::{Duration, Instant};

    /// Bucket i counts samples with smallest exclusive bound 2^i µs; bucket 31 includes overflow.
    pub struct Hist {
        sum_us: AtomicU64,
        buckets: [AtomicU64; 32],
    }

    impl Hist {
        pub(crate) fn export(&self, out: &mut String, name: &str) {
            // Prometheus bounds are inclusive; the stored microsecond bounds are exclusive.
            let bounds: [f64; 31] = std::array::from_fn(|i| ((1u64 << i) - 1) as f64 / 1e6);
            let bins = self.buckets.each_ref().map(|b| b.load(Relaxed));
            tenon_client::metrics::header(out, name, "histogram");
            tenon_client::metrics::histogram(
                out,
                name,
                "",
                &bounds,
                &bins,
                self.sum_us.load(Relaxed) as f64 / 1e6,
            );
        }

        const fn new() -> Self {
            Hist { sum_us: AtomicU64::new(0), buckets: [const { AtomicU64::new(0) }; 32] }
        }

        pub fn record(&self, d: Duration) {
            let us = d.as_micros().min(u64::MAX as u128) as u64;
            let b = (u64::BITS - us.leading_zeros()).min(31) as usize;
            self.sum_us.fetch_add(us, Relaxed);
            self.buckets[b].fetch_add(1, Relaxed);
        }

        /// Records the time since `t`.
        pub fn since(&self, t: Instant) {
            self.record(t.elapsed());
        }

        /// The bucket bound (µs) under which a fraction `q` of the samples fall.
        fn quantile(counts: &[u64], q: f64) -> u64 {
            let n: u64 = counts.iter().sum();
            let want = ((n as f64) * q).ceil().max(1.0) as u64;
            let mut seen = 0;
            for (i, c) in counts.iter().enumerate() {
                seen += c;
                if seen >= want {
                    return 1 << i;
                }
            }
            0
        }

        /// For phase quantiles, subtract two samples from the same process elementwise.
        /// Each bucket is a lifetime, non-overlapping count.
        pub(crate) fn phase_json(&self) -> Value {
            let counts = self.buckets.each_ref().map(|b| b.load(Relaxed));
            json!({
                "count": counts.iter().sum::<u64>(),
                "sum_us": self.sum_us.load(Relaxed),
                "p99_us_under": Self::quantile(&counts, 0.99),
                "p999_us_under": Self::quantile(&counts, 0.999),
                "buckets": counts,
            })
        }

        fn json(&self) -> Value {
            let counts: Vec<u64> = self.buckets.iter().map(|b| b.load(Relaxed)).collect();
            let n: u64 = counts.iter().sum();
            json!({
                "count": n,
                "mean_us": self.sum_us.load(Relaxed).checked_div(n).unwrap_or(0),
                "p50_us_under": Self::quantile(&counts, 0.5),
                "p99_us_under": Self::quantile(&counts, 0.99),
                "max_us_under": counts.iter().rposition(|&c| c > 0).map_or(0, |i| 1u64 << i),
            })
        }
    }

    /// File syncs (including the manifest). A directory barrier is a separate operation.
    pub static FSYNC: Hist = Hist::new();
    pub(crate) static WAL_STARTED: AtomicU64 = AtomicU64::new(0);
    pub static WAL_SYNC: Hist = Hist::new();

    /// Split at a histogram boundary. At 16 ms per sync, the prepare and
    /// commit rounds of one indexed write can already take over 100 ms.
    pub(crate) fn wal_syncs() -> [u64; 2] {
        let (fast, slow) = WAL_SYNC.buckets.split_at(15); // 2^14 µs
        [fast, slow].map(|b| b.iter().map(|n| n.load(Relaxed)).sum())
    }
    pub static SST_SYNC: Hist = Hist::new();
    pub static MANIFEST_SYNC: Hist = Hist::new();
    pub static DIR_SYNC: Hist = Hist::new();
    /// A storage core's loop iteration, excluding the wait for input.
    pub static CORE_LOOP: Hist = Hist::new();
    /// The core loop's WAL sync and what follows it before replies are released.
    pub static CORE_FLUSH: Hist = Hist::new();
    /// First Next dispatch to matching Grant at the core, across all cores on this node.
    pub(crate) static NEXT_GRANT: Hist = Hist::new();
    /// LSM flush/compaction work on the storage core thread (with a background thread: scheduling
    /// and installs only).
    pub static MAINTAIN: Hist = Hist::new();
    /// A flush/compaction step on a background thread (`Lsm::background`).
    pub static COMPACT: Hist = Hist::new();
    /// An API request, until its response head (a watch: until it starts streaming).
    pub static API: Hist = Hist::new();
    pub static RESPONSES: [AtomicU64; 6] = [const { AtomicU64::new(0) }; 6];
    pub static INFLIGHT: AtomicU64 = AtomicU64::new(0);

    pub struct Request;
    impl Drop for Request {
        fn drop(&mut self) {
            INFLIGHT.fetch_sub(1, Relaxed);
        }
    }
    // Count only refusals, with no per-request counter or per-UID metric labels.
    pub(crate) static API_RATE_FULL: AtomicU64 = AtomicU64::new(0);
    pub(crate) static API_WATCH_FULL: AtomicU64 = AtomicU64::new(0);
    pub(crate) static API_LANE_FULL: AtomicU64 = AtomicU64::new(0);
    pub(crate) static API_QUEUE_FULL: AtomicU64 = AtomicU64::new(0);
    pub(crate) static API_QUEUE_EXPIRED: AtomicU64 = AtomicU64::new(0);
    /// Peer frames dispatched by the reading connection, and those queued for the router.
    pub static DIRECT_FRAMES: AtomicU64 = AtomicU64::new(0);
    pub static ROUTER_FRAMES: AtomicU64 = AtomicU64::new(0);
    pub static LEADER_UPDATES: AtomicU64 = AtomicU64::new(0);
    /// Mesh pressure before peer admission. Count failed dials (including retries), refused
    /// inbound handshakes, rejected send calls (one per batch), and dropped cell frames.
    pub(crate) static DIAL_FAILURES: AtomicU64 = AtomicU64::new(0);
    pub(crate) static HANDSHAKE_FULL: AtomicU64 = AtomicU64::new(0);
    pub(crate) static SEND_OVERSIZE: AtomicU64 = AtomicU64::new(0);
    pub(crate) static SEND_BYTES_FULL: AtomicU64 = AtomicU64::new(0);
    pub(crate) static SEND_QUEUE_FULL: AtomicU64 = AtomicU64::new(0);
    pub(crate) static CELL_FULL: AtomicU64 = AtomicU64::new(0);
    /// Backpressure before dispatch to a core, in peer budget order (read, scan, write).
    pub static PEER_REFUSED: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];
    /// Bytes the LSM wrote, by kind: WAL, flush, L0 merge, tier merge, stale rewrite.
    pub static STORE_BYTES: [AtomicU64; 5] = [const { AtomicU64::new(0) }; 5];
    pub static DISK_AVAILABLE_BYTES: AtomicU64 = AtomicU64::new(0);
    pub static DISK_CAPACITY_BYTES: AtomicU64 = AtomicU64::new(0);
    pub static DISK_RESERVE_BYTES: AtomicU64 = AtomicU64::new(0);
    pub static DISK_SAMPLE_ERRORS: AtomicU64 = AtomicU64::new(0);
    pub static DISK_REFUSED: AtomicU64 = AtomicU64::new(0);

    pub fn json() -> Value {
        json!({
            "fsync": FSYNC.json(),
            "wal_sync": WAL_SYNC.json(),
            "sst_sync": SST_SYNC.json(),
            "manifest_sync": MANIFEST_SYNC.json(),
            "dir_sync": DIR_SYNC.json(),
            "core_loop": CORE_LOOP.json(),
            "core_flush": CORE_FLUSH.json(),
            "maintain": MAINTAIN.json(),
            "compact": COMPACT.json(),
            "api": API.json(),
            "admission_refused": {
                "rate": API_RATE_FULL.load(Relaxed),
                "watches": API_WATCH_FULL.load(Relaxed),
                "tenant_queue": API_LANE_FULL.load(Relaxed),
                "shared_queue": API_QUEUE_FULL.load(Relaxed),
                "expired": API_QUEUE_EXPIRED.load(Relaxed),
            },
            "direct_frames": DIRECT_FRAMES.load(Relaxed),
            "router_frames": ROUTER_FRAMES.load(Relaxed),
            "router": crate::node::router_stats(),
            "mesh": {
                "dial_failures": DIAL_FAILURES.load(Relaxed),
                "handshake_full": HANDSHAKE_FULL.load(Relaxed),
                "send_oversize": SEND_OVERSIZE.load(Relaxed),
                "send_bytes_full": SEND_BYTES_FULL.load(Relaxed),
                "send_queue_full": SEND_QUEUE_FULL.load(Relaxed),
                "cell_full": CELL_FULL.load(Relaxed),
            },
            "peer_refused": {
                "reads": PEER_REFUSED[0].load(Relaxed),
                "scans": PEER_REFUSED[1].load(Relaxed),
                "writes": PEER_REFUSED[2].load(Relaxed),
            },
            "store_bytes": STORE_BYTES.each_ref().map(|b| b.load(Relaxed)),
            "disk_available_bytes": DISK_AVAILABLE_BYTES.load(Relaxed),
            "disk_reserve_bytes": DISK_RESERVE_BYTES.load(Relaxed),
            "disk_sample_errors": DISK_SAMPLE_ERRORS.load(Relaxed),
            "disk_refused": DISK_REFUSED.load(Relaxed),
        })
    }

    // For inline modules `include!` resolves relative to lib.rs without a src/stats/ directory.
    #[cfg(test)]
    include!("../tests/unit/stats.rs");
}

pub mod coordinator {
    //! `tenon coordinator`: runs the sans-IO `repl::coord::Coordinator` over the TLS frame mesh.
    //! Flags: `--id N` (or `--ordinal N`: the Nth `--coordinator`, from 0) `--listen ADDR --cert FILE`
    //! `--key FILE --ca FILE --data DIR`
    //! `--coordinator ID=ADDR` (repeat, includes self) `--node ID=ADDR` (repeat)
    //! `--cells N` (fixed; default 1) `--groups N` (total; default 8 x max(node count, 1))
    //! `--dead-timeout-ms N` (default 30 min)
    //! `--groups-per-node N` (auto split; default 0: off) `--health-listen ADDR`.
    //! Sequencer chunk and lease are `coord::CHUNK` / `coord::SEQ_LEASE`.
    //! Durability: each cell's register `Acceptor` is written to one of two slots `register.{0,1}`
    //! in `DIR` (one cell) or `DIR/cell-I` (multiple cells) and
    //! fdatasync'ed (`load`; on the `Disk` thread) before any message from the
    //! same or a later action batch is sent; batches with nothing to persist and none queued are sent
    //! at once. Up to `DRAIN` ready inbound frames are handled before one persist, so a sustained
    //! backlog cannot starve ticks (lease renewal), disk completions or SIGTERM.

    use crate::authn;
    use crate::net::{Auth, Jwt, Net, PeerId, Role, Tls};
    use crate::node::core::fatal;
    use crate::repl::coord::{self, Config, Coordinator, Msg};
    use crate::repl::register::Acceptor;
    use crate::repl::{self, Action, Rng};
    use std::collections::{HashMap, VecDeque};
    use std::error::Error;
    use std::fmt::Display;
    use std::io;
    use std::net::SocketAddr;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread::JoinHandle;
    use std::time::{Duration, Instant, SystemTime};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::signal::unix::{SignalKind, signal};
    use tokio::sync::mpsc::{self, UnboundedReceiver, error::TrySendError};
    use tokio::sync::watch;

    /// Driver tick period in ms (`now` is ms since process start).
    pub const TICK: Duration = Duration::from_millis(10);
    /// Inbound frames handled per select iteration (the storage core's drain bound): a sustained
    /// backlog must release the loop so ticks renew the lease and disk/signal handling runs.
    const DRAIN: usize = 1024;
    /// Simultaneous `--health-listen` probes; excess connections are dropped.
    const PROBES: usize = 64;
    /// Whole probe exchange deadline, so a silent client cannot hold a slot.
    const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
    /// Test hook: the threads that wrote the register.
    #[cfg(test)]
    pub static PERSISTED_ON: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(vec![]);
    const FILE: &str = "register";
    type Act = Action<Msg, Acceptor, ()>;

    /// One shared help text: the flags each subcommand accepts (keep in sync with the parsers).
    pub const USAGE: &str = "usage:
  tenon node --listen ADDR --cert FILE --key FILE --client-ca FILE [--extensions FILE] [--workload-issuer URL --workload-signing-key FILE [--workload-public-key FILE ...]] [--data DIR] [--cells N (1..=256, fixed per data dir; default 1)] [--groups N (dev mode total; default 8 x cores)] [--bookmark-interval 3s] [--tombstone-retention 1h] [--max-requests-inflight 400] [--max-mutating-requests-inflight 200] [--id N | --ordinal N (id 1000+N, renewed if the data dir is lost)] [--cores C (fixed per data dir: default its own, else cpus/2 up to 8, 16 from 64 cpus)] [--health-listen ADDR (readiness)] [--shutdown-delay-duration D (0s: fail /readyz on SIGTERM, keep serving D, then drain)] [--coordinator ID=ADDR ... --peer-listen ADDR --peer-cert F --peer-key F --peer-ca F [peer JWT flags] [--peer-advertise HOST:PORT (join, or move, by itself)] [--node ID=ADDR (seed) ...]] (no --coordinator: single-node dev mode)
  tenon coordinator (--id N | --ordinal N (the Nth --coordinator)) --listen ADDR --cert F --key F --ca F [peer JWT flags] [--data DIR (default coordinator-data)] --coordinator ID=ADDR [--coordinator ...] [--node ID=ADDR ...] [--cells N (1..=256, fixed per data dir; default 1)] [--groups N (total, at least one per cell; default 8 x max(nodes,1))] [--dead-timeout-ms N (default 1800000)] [--groups-per-node N (split up to N per node across all cells; default 0: off)] [--racks N (rack = ID % 1000 % N; default 0: off)] [--placement-cores N (storage cores per node; default 8)] [--health-listen ADDR]
  node: [--service-ca FILE (restricted service identities)] [--shutdown-mode drain|restart (restart requires --data)]
  cold restore (node and coordinator): --peer-seeds-only true (dial only explicit --node and --coordinator addresses)
  peer JWT flags: --peer-oidc-* --peer-allow ROLE:ID=USER|node:@ORDINAL=USER ... (--peer-token FILE | --peer-token-command ARG ...)
  tenon admin (node add ID=ADDR | node remove ID | split G | ranges LO=G,...) [--cell I (split/ranges; default 0)] --server URL --cert F --key F --ca F
  tenon --help | -h: this text (also accepted after node, coordinator or admin)";

    pub fn peer(v: &str) -> Result<(u32, String), Box<dyn Error>> {
        match v.split_once('=') {
            Some((id, a)) if coord::host_port(a) => Ok((id.parse()?, a.into())),
            _ => Err("expected ID=HOST:PORT".into()),
        }
    }

    #[derive(Default)]
    pub struct PeerFlags {
        pub seeds_only: bool,
        oidc: Option<authn::OidcFlags>,
        token: String,
        command: Vec<String>,
        allow: Vec<(Role, PeerId, String)>,
    }

    impl PeerFlags {
        pub fn set(&mut self, flag: &str, value: String) -> Result<(), Box<dyn Error>> {
            match flag {
                "--peer-seeds-only" => self.seeds_only = pflag(flag, &value, value.parse())?,
                "--peer-token" => self.token = value,
                "--peer-token-command" => self.command.push(value),
                "--peer-allow" => {
                    let (peer, user) = value.split_once('=').ok_or("expected ROLE:ID=USER")?;
                    let (role, id) = crate::net::parse_cn(&format!("tenon:{peer}"))
                        .filter(|(_, id)| !matches!(id, PeerId::Wildcard))
                        .ok_or("expected node:ID, node:@ORDINAL or coordinator:ID")?;
                    if user.is_empty() {
                        return Err("empty peer user".into());
                    }
                    self.allow.push((role, id, user.into()));
                }
                f if f.starts_with("--peer-oidc-") => {
                    let o = self.oidc.get_or_insert_default();
                    match f {
                        "--peer-oidc-issuer-url" if o.issuer.is_empty() => o.issuer = value,
                        "--peer-oidc-issuer-url" => {
                            return Err("expected one peer OIDC issuer".into());
                        }
                        "--peer-oidc-client-id" => o.client_id = value,
                        "--peer-oidc-username-claim" => o.username_claim = Some(value),
                        "--peer-oidc-username-prefix" => o.username_prefix = Some(value),
                        "--peer-oidc-groups-claim" => o.groups_claim = Some(value),
                        "--peer-oidc-groups-prefix" => o.groups_prefix = value,
                        "--peer-oidc-ca-file" => o.ca_file = Some(value),
                        "--peer-oidc-discovery-url" => o.discovery_url = Some(value),
                        _ => return Err(format!("unknown flag {flag}").into()),
                    }
                }
                _ => return Err(format!("unknown flag {flag}").into()),
            }
            Ok(())
        }

        pub fn audience(&self) -> Option<(String, String)> {
            self.oidc.as_ref().map(|o| (o.issuer.clone(), o.client_id.clone()))
        }

        pub fn auth(self, tls: Tls, role: Role, id: u32) -> Result<Auth, Box<dyn Error>> {
            if self.allow.is_empty()
                && self.token.is_empty()
                && self.command.is_empty()
                && self.oidc.is_none()
            {
                if !tls.cert.is_empty() {
                    tls.check_id(role, id)?;
                }
                return Ok(Auth::Tls(tls));
            }
            let Some(f) = &self.oidc else {
                return Err(format!("expected one peer OIDC issuer\n{USAGE}").into());
            };
            if self.allow.is_empty() {
                return Err("--peer-allow is required".into());
            }
            tls.check_id(role, id)?;
            let token = tenon_client::Token::load(&self.token, &self.command)?
                .ok_or("missing peer token source")?;
            let oidc = authn::Oidc::start_peer(f)?;
            Ok(Auth::Jwt(tls, Arc::new(Jwt { token, oidc, allow: self.allow })))
        }
    }

    /// Parse a flag's value, naming the flag on failure: `--groups: invalid value "abc": <reason>`.
    pub fn pflag<T, E: Display>(f: &str, v: &str, r: Result<T, E>) -> Result<T, Box<dyn Error>> {
        r.map_err(|e| format!("{f}: invalid value {v:?}: {e}").into())
    }

    pub fn parse_cells(v: &str) -> Result<u32, Box<dyn Error>> {
        let n = pflag("--cells", v, v.parse())?;
        if !(1..=256).contains(&n) {
            return Err("--cells must be 1..=256".into());
        }
        Ok(n)
    }

    /// `--f v` / `--f=v` pairs in order; a bare word (admin's positional arguments) has flag "".
    pub fn flags(args: &[String]) -> Result<Vec<(String, String)>, Box<dyn Error>> {
        let (mut out, mut it) = (vec![], args.iter());
        while let Some(a) = it.next() {
            out.push(match a.split_once('=') {
                _ if !a.starts_with("--") => (String::new(), a.clone()),
                Some((f, v)) => (f.into(), v.into()),
                None => (
                    a.clone(),
                    it.next()
                        .filter(|v| !v.starts_with("--"))
                        .ok_or(format!("{a}: unknown flag or missing value"))?
                        .clone(),
                ),
            });
        }
        Ok(out)
    }

    /// The register is two slots, `register.0` and `register.1`, overwritten alternately in place:
    /// `[seq u64][len u32][crc32c of seq, len and acceptor][acceptor]`. A torn write leaves the other
    /// slot intact, so a persist is one pwrite + fdatasync (no tmp file, rename or directory fsync).
    /// The valid slot with the highest seq wins. Only the embedded driver starts with missing
    /// slots (or a lone torn first write); `register_dirs` provisions both before standalone use.
    pub fn load(dir: &Path) -> Result<Option<Acceptor>, Box<dyn Error>> {
        let (slots, newest) = slots(dir)?;
        // The previous process may have died between pwrite and sync, even on initial
        // creation. Stabilize the recovered state before voting or overwriting its fallback.
        if let Some((s, _)) = &newest {
            std::fs::File::open(dir.join(format!("{FILE}.{}", s % 2)))?.sync_all()?;
        }
        // Also stabilize names left by a process interrupted before its directory sync.
        crate::store::disk::sync_dir(dir)?;
        if let Some((_, a)) = newest {
            return Ok(Some(a));
        }
        match slots {
            0 | 1 => Ok(None),
            _ => Err("corrupt register slots".into()),
        }
    }

    /// The number of slot files and the valid one with the highest seq.
    fn slots(dir: &Path) -> io::Result<(usize, Option<(u64, Acceptor)>)> {
        let (mut n, mut newest) = (0, None::<(u64, Acceptor)>);
        for i in 0..2 {
            let b = match std::fs::read(dir.join(format!("{FILE}.{i}"))) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                r => r?,
            };
            n += 1;
            let Some(h) = b.get(..16) else { continue };
            let seq = u64::from_le_bytes(h[..8].try_into().unwrap());
            let len = u32::from_le_bytes(h[8..12].try_into().unwrap()) as usize;
            let crc = u32::from_le_bytes(h[12..].try_into().unwrap());
            let Some(body) = b.get(16..16 + len) else {
                continue;
            };
            if crc32c::crc32c_append(crc32c::crc32c(&h[..12]), body) != crc {
                continue;
            }
            // A valid checksum with an unknown encoding isn't a torn write. Falling
            // back to an older slot (or genesis) could forget an acknowledged promise.
            let a = repl::decode(body).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, format!("invalid {FILE}.{i} acceptor"))
            })?;
            if newest.as_ref().is_none_or(|(s, _)| seq > *s) {
                newest = Some((seq, a));
            }
        }
        Ok((n, newest))
    }

    /// Durable before an ack is sent (`load`). `seq` is the last slot written (`None`: read it).
    pub fn persist(dir: &Path, a: &Acceptor, seq: &mut Option<u64>) -> Result<(), Box<dyn Error>> {
        #[cfg(test)]
        PERSISTED_ON.lock().unwrap().push(std::thread::current().name().unwrap_or("").into());
        write_slot(dir, a, seq)
    }

    fn slot_bytes(s: u64, a: &Acceptor) -> Vec<u8> {
        let body = repl::encode(a);
        let mut b = Vec::with_capacity(16 + body.len());
        b.extend_from_slice(&s.to_le_bytes());
        b.extend_from_slice(&(body.len() as u32).to_le_bytes());
        let crc = crc32c::crc32c_append(crc32c::crc32c(&b), &body);
        b.extend_from_slice(&crc.to_le_bytes());
        b.extend_from_slice(&body);
        b
    }

    fn write_slot(dir: &Path, a: &Acceptor, seq: &mut Option<u64>) -> Result<(), Box<dyn Error>> {
        use std::os::unix::fs::FileExt;
        let s = match *seq {
            Some(s) => s,
            None => slots(dir)?.1.map_or(0, |(s, _)| s),
        } + 1;
        let b = slot_bytes(s, a);
        let path = dir.join(format!("{FILE}.{}", s % 2));
        // After the first two writes both names must exist. Never recreate a lost slot.
        let create = s <= 2;
        let f =
            std::fs::OpenOptions::new().write(true).create(create).truncate(false).open(&path)?;
        f.write_all_at(&b, 0)?;
        f.sync_data()?;
        if create {
            // A new slot's directory entry must be durable before anything it acknowledges.
            std::fs::File::open(dir)?.sync_all()?;
        }
        *seq = Some(s);
        Ok(())
    }

    /// Replaces `dir/name`: tmp + fdatasync + rename + directory fsync.
    pub fn durable(dir: &Path, name: &str, b: &[u8]) -> io::Result<()> {
        let tmp = dir.join(format!("{name}.tmp"));
        std::fs::write(&tmp, b)?;
        std::fs::File::open(&tmp)?.sync_all()?; // fsync is per inode: flushes the write above
        std::fs::rename(&tmp, dir.join(name))?;
        std::fs::File::open(dir)?.sync_all()
    }

    /// Bind a locked data directory to its peer. Addresses can move, but another
    /// peer must never vote with this peer's durable promises.
    pub(crate) fn pin_id(dir: &Path, name: &str, id: u32) -> io::Result<()> {
        let path = dir.join(name);
        match std::fs::read_to_string(&path) {
            Ok(v) if v.trim().parse() == Ok(id) => Ok(()),
            Ok(v) => {
                Err(io::Error::other(format!("{} contains {v:?}, expected {id}", path.display())))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                durable(dir, name, id.to_string().as_bytes())
            }
            Err(e) => Err(e),
        }
    }

    /// Register writes off the event loop (thread `coordinator-disk`), shared with dev mode: a batch
    /// with an acceptor to persist, and every batch after it while one is queued (it may depend on
    /// that state, e.g. a decision counting the unsynced self-vote), is released by the thread in FIFO
    /// order after the write. `.1` counts the queued batches; `.2` is the sequencer state
    /// (`Coordinator::seq`) when nothing was last queued: durable.
    pub struct Disk<T>(std::sync::mpsc::Sender<(Option<Acceptor>, T)>, usize, Seq);

    type Seq = (bool, u64, u64, u64);

    /// The disk thread (join it after dropping the `Disk`) and the receiver of persisted batches.
    pub fn disk<T: Send + 'static>(
        dir: Option<PathBuf>,
    ) -> (Disk<T>, UnboundedReceiver<T>, JoinHandle<()>) {
        disk_thread(dir, None)
    }

    fn disk_thread<T: Send + 'static>(
        dir: Option<PathBuf>,
        lock: Option<Arc<std::fs::File>>,
    ) -> (Disk<T>, UnboundedReceiver<T>, JoinHandle<()>) {
        let (tx, todo) = std::sync::mpsc::channel::<(Option<Acceptor>, T)>();
        let (done_tx, done) = tokio::sync::mpsc::unbounded_channel();
        let persist = move || {
            // An exiting event loop can still have writes queued on this thread.
            let _lock = lock;
            let mut seq = None;
            // One write covers every queued batch: acceptor states are monotone, the last one wins.
            while let Ok(first) = todo.recv() {
                let (mut last, mut ts) = (None, vec![]);
                for (d, t) in std::iter::once(first).chain(todo.try_iter()) {
                    last = d.or(last);
                    ts.push(t);
                }
                if let (Some(d), Some(dir)) = (last, &dir) {
                    persist(dir, &d, &mut seq)
                        .unwrap_or_else(|e| fatal(&format!("coordinator persist failed: {e}")));
                }
                ts.into_iter().for_each(|t| drop(done_tx.send(t)));
            }
        };
        let h = std::thread::Builder::new().name("coordinator-disk".into()).spawn(persist);
        (Disk(tx, 0, Seq::default()), done, h.expect("spawn coordinator-disk"))
    }

    impl<T> Disk<T> {
        /// Returns the batch if it may be sent now, else queues it behind the write.
        pub fn submit(&mut self, d: Option<Acceptor>, t: T, seq: Seq) -> Option<T> {
            if d.is_none() && self.1 == 0 {
                self.2 = seq;
                return Some(t);
            }
            self.1 += 1;
            // the queue grows only while an fsync stalls; a disk stalled this long fail-stops.
            if self.1 > 1 << 20 {
                fatal("coordinator disk stalled");
            }
            let _ = self.0.send((d, t));
            None
        }

        /// A batch came back from the disk thread.
        pub fn done(&mut self, seq: Seq) {
            self.1 -= 1;
            if self.1 == 0 {
                self.2 = seq;
            }
        }

        /// Grants and positions that may leave ahead of the queue: no queued batch (nor the one
        /// being submitted) changed the sequencer state (lease, chunk, epoch), so they derive only
        /// from durable decisions and a slow register write never delays them.
        pub fn early(&self, seq: Seq, sends: &mut Vec<(u32, Msg)>) -> Vec<(u32, Msg)> {
            if seq != self.2 {
                return vec![];
            }
            let eligible = |(_, m): &(u32, Msg)| matches!(m, Msg::Grant { .. } | Msg::Pos { .. });
            if sends.iter().all(eligible) {
                return std::mem::take(sends);
            }
            let (early, rest) = std::mem::take(sends).into_iter().partition(eligible);
            *sends = rest;
            early
        }
    }

    /// A batch's grants and positions, unless released only after the lease they were issued under
    /// (a slow register write): another coordinator may have taken over and issued revisions since.
    fn live(now: u64, lease: u64, sends: Vec<(u32, Msg)>) -> Vec<(u32, Msg)> {
        if now < lease {
            return sends;
        }
        let stale = |m: &Msg| matches!(m, Msg::Grant { .. } | Msg::Pos { .. });
        sends.into_iter().filter(|(_, m)| !stale(m)).collect()
    }

    /// `first` plus the ready frames behind it, at most `DRAIN` in FIFO order. `try_recv` stops there
    /// so the event loop regains control between batches.
    fn inbound(
        first: (u32, bytes::Bytes),
        rx: &mut tokio::sync::mpsc::Receiver<(u32, bytes::Bytes)>,
    ) -> impl Iterator<Item = (u32, bytes::Bytes)> + '_ {
        std::iter::once(first).chain(std::iter::from_fn(|| rx.try_recv().ok())).take(DRAIN)
    }

    /// Execute one action batch in memory: returns the last acceptor to persist (states are monotone)
    /// and the sends, which must wait for that persist. Sends addressed to `me` are handled here: the
    /// transport rejects self-connections, but the CASPaxos quorum includes this coordinator's own
    /// acceptor. Shared with the coordinator embedded in a dev-mode node (`crate::node`).
    pub fn execute(
        me: u32,
        now: u64,
        c: &mut Coordinator,
        acts: Vec<Act>,
    ) -> (Option<Acceptor>, Vec<(u32, Msg)>) {
        let (mut todo, mut sends, mut durable) = (VecDeque::from(acts), vec![], None);
        while let Some(a) = todo.pop_front() {
            match a {
                Action::Persist(d) => durable = Some(d),
                Action::Send { to, msg } if to == me => {
                    for a in c.handle(now, me, msg).into_iter().rev() {
                        todo.push_front(a);
                    }
                }
                Action::Send { to, msg } => sends.push((to, msg)),
                Action::Done { .. } => {}
            }
        }
        (durable, sends)
    }

    /// `--health-listen ADDR`: plain HTTP probe; `ready(path)` decides 200 or 503.
    pub async fn health_by(
        addr: SocketAddr,
        ready: impl Fn(&str) -> bool + Send + 'static,
    ) -> io::Result<()> {
        let l = tokio::net::TcpListener::bind(addr).await?;
        let ready = Arc::new(Mutex::new(ready));
        let slots = Arc::new(tokio::sync::Semaphore::new(PROBES));
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let Ok(permit) = slots.clone().try_acquire_owned() else {
                    continue; // drop the socket: too many pending probes
                };
                let ready = ready.clone();
                tokio::spawn(async move {
                    let _ = tokio::time::timeout(PROBE_TIMEOUT, async {
                        // Read the request line first: closing on unread data would reset the connection.
                        let mut b = [0; 1024];
                        let mut n = 0;
                        let path = loop {
                            match s.read(&mut b[n..]).await {
                                Ok(0) | Err(_) => break None,
                                Ok(k) => n += k,
                            }
                            if let Some(i) = b[..n].iter().position(|&c| c == b'\n') {
                                let mut line = &b[..i];
                                if line.last() == Some(&b'\r') {
                                    line = &line[..line.len() - 1];
                                }
                                let Ok(line) = std::str::from_utf8(line) else {
                                    break None;
                                };
                                let mut parts = line.split_whitespace();
                                let (Some(_), Some(path), Some(version)) =
                                    (parts.next(), parts.next(), parts.next())
                                else {
                                    break None;
                                };
                                if parts.next().is_some() || !version.starts_with("HTTP/") {
                                    break None;
                                }
                                break Some(path.split('?').next().unwrap_or("").to_string());
                            }
                            if n == b.len() {
                                break None;
                            }
                        };
                        let code = match path {
                            Some(path) if ready.lock().unwrap()(path.as_str()) => "200 OK",
                            _ => "503 Service Unavailable",
                        };
                        let r = format!(
                            "HTTP/1.1 {code}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                        );
                        let _ = s.write_all(r.as_bytes()).await;
                    })
                    .await;
                    drop(permit);
                });
            }
        });
        Ok(())
    }

    /// `--health-listen ADDR`: plain HTTP readiness probe (`ready()`: 200, else 503; any path).
    pub async fn health(
        addr: SocketAddr,
        ready: impl Fn() -> bool + Send + 'static,
    ) -> io::Result<()> {
        health_by(addr, move |_| ready()).await
    }

    /// Fully retired ids remain in ClusterState forever. Keep a reply route only while they
    /// heartbeat, long enough to reuse a connection (and its retry backoff) across versions.
    #[derive(Default)]
    struct NodePeers {
        version: u64,
        recent: HashMap<u32, u64>,
        sweep: u64,
        dirty: bool,
    }

    impl NodePeers {
        fn heartbeat(&mut self, now: u64, from: u32, s: &coord::ClusterState) {
            if s.nodes.get(&from).is_some_and(|i| i.dead) {
                self.dirty |= self.recent.insert(from, now).is_none();
            }
        }

        fn sync(&mut self, now: u64, s: &coord::ClusterState, net: &Net, id: u32) {
            if now >= self.sweep {
                self.sweep = now + 1_000;
                let n = self.recent.len();
                self.recent.retain(|_, last| now - *last < 10_000);
                self.dirty |= n != self.recent.len();
            }
            if !self.dirty && self.version == s.version {
                return;
            }
            self.dirty = false;
            self.version = s.version;
            // Same membership as ClusterState::lists, without scanning every group per tombstone.
            let used: std::collections::HashSet<_> =
                s.groups.iter().flat_map(|g| g.members.iter().chain(&g.prev)).copied().collect();
            let nodes = s
                .nodes
                .iter()
                .filter(|(n, i)| !i.dead || used.contains(*n) || self.recent.contains_key(*n));
            net.set_peers(id, nodes.map(|(&n, i)| (n, i.addr.as_str())));
        }
    }

    /// Under the root lock, `cells` fixes the layout and `coordinator-id` commits it before
    /// any voter starts. Seed both slots with the non-voting initial state: even a voter
    /// that never heard from a peer must be distinguishable from a lost register.
    fn register_dirs(root: &Path, cells: u32) -> io::Result<Vec<PathBuf>> {
        let pinned = root.join("coordinator-id").try_exists()?;
        if !root.join("cells").try_exists()? {
            for entry in std::fs::read_dir(root)? {
                let name = entry?.file_name();
                let name = name.to_string_lossy();
                if name.starts_with("cell-")
                    || matches!(name.as_ref(), "coordinator-id" | "register.0" | "register.1")
                {
                    return Err(io::Error::other(format!(
                        "{}: existing coordinator data without --cells marker",
                        root.display()
                    )));
                }
            }
        }
        pin_id(root, "cells", cells).map_err(|e| io::Error::other(format!("--cells: {e}")))?;
        // A prior process may have died after renaming a marker but before syncing the root.
        crate::store::disk::sync_dir(root)?;
        let dirs = if cells == 1 {
            vec![root.to_owned()]
        } else {
            (0..cells).map(|i| root.join(format!("cell-{i}"))).collect()
        };
        let initial =
            [1, 2].map(|s| (format!("{FILE}.{}", s % 2), slot_bytes(s, &Acceptor::default())));
        // Validate all surviving data before completing an interrupted bootstrap.
        for d in &dirs {
            match d.symlink_metadata() {
                Ok(m) if m.is_dir() => {}
                Err(e) if !pinned && e.kind() == io::ErrorKind::NotFound => continue,
                _ => {
                    return Err(io::Error::other(format!(
                        "missing cell directory {}",
                        d.display()
                    )));
                }
            }
            for (name, empty) in &initial {
                let path = d.join(name);
                match path.symlink_metadata() {
                    Ok(m) if m.is_file() => {}
                    Err(e) if !pinned && e.kind() == io::ErrorKind::NotFound => continue,
                    _ => return Err(io::Error::other(format!("missing slot {}", path.display()))),
                }
                // Atomic creation leaves only complete initial slots before the ID.
                if !pinned && std::fs::read(&path)? != *empty {
                    return Err(io::Error::other(format!(
                        "{} has data but no coordinator-id",
                        path.display()
                    )));
                }
            }
        }
        if !pinned {
            for d in &dirs {
                std::fs::create_dir_all(d)?;
                for (name, empty) in &initial {
                    durable(d, name, empty)?;
                }
            }
            // The cell names must survive even a crash during publication of coordinator-id.
            crate::store::disk::sync_dir(root)?;
        }
        Ok(dirs)
    }

    type Input = mpsc::Receiver<(u32, bytes::Bytes)>;
    /// The router publishes the cell's group count before subscribing. Coordinators leave it zero.
    pub(crate) type CellInput = (Input, Arc<AtomicUsize>);

    /// Each worker decodes on its own task. Keep FIFO order and the connection's receive
    /// permit through the bounded queue, and avoid the extra hop entirely for a single cell.
    pub(crate) fn inputs(cells: u32, mut rx: Input) -> Vec<CellInput> {
        if cells == 1 {
            return vec![(rx, Arc::default())];
        }
        const MAX: usize = 4 * DRAIN;
        let (tx, inputs): (Vec<_>, Vec<_>) = (0..cells)
            .map(|_| {
                let (tx, rx) = mpsc::channel(MAX);
                let groups = Arc::new(AtomicUsize::new(0));
                ((tx, groups.clone()), (rx, groups))
            })
            .unzip();
        tokio::spawn(async move {
            while let Some((from, frame)) = rx.recv().await {
                if let Some((cell, body)) = Net::split(cells, frame) {
                    // Allow two aligned watermark rounds, bounded even after many splits.
                    // Only this task enqueues, so the backlog can only shrink before try_send.
                    let (tx, groups) = &tx[cell as usize];
                    let queued = MAX - tx.capacity();
                    let full = queued >= DRAIN && queued >= 2 * groups.load(Ordering::Relaxed);
                    // Just like a full mesh send queue, drop on overflow. The replication
                    // protocol retries and the watch merger detects gaps via `prev`.
                    // Waiting here would block every cell behind one stalled worker.
                    if full || matches!(tx.try_send((from, body)), Err(TrySendError::Full(_))) {
                        crate::stats::CELL_FULL.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        });
        inputs
    }

    pub async fn run(args: &[String]) -> Result<(), Box<dyn Error>> {
        // First: as a container's PID 1, it would ignore a SIGTERM that has no handler yet.
        let mut term = signal(SignalKind::terminate())?;
        let (mut id, mut listen, mut data) =
            (0, "127.0.0.1:6000".parse()?, "coordinator-data".into());
        let (mut tls, mut ordinal, mut probes) = (Tls::default(), None, None);
        let (mut coords, mut nodes, mut groups, mut dead_timeout) =
            (vec![], vec![], 0, 30 * 60_000);
        let mut peers = PeerFlags::default();
        let (mut cells, mut split) = (1, 0);
        let mut placement = coord::Placement::default();
        for (f, v) in flags(&args[2..]).map_err(|e| format!("{e}\n{USAGE}"))? {
            match f.as_str() {
                "--id" => id = pflag(&f, &v, v.parse())?,
                "--ordinal" => ordinal = Some(pflag(&f, &v, v.parse::<usize>())?),
                "--listen" => listen = pflag(&f, &v, v.parse())?,
                "--health-listen" => probes = Some(pflag(&f, &v, v.parse())?),
                "--data" => data = PathBuf::from(v),
                "--cert" => tls.cert = v,
                "--key" => tls.key = v,
                "--ca" => tls.ca = v,
                f if f.starts_with("--peer-") => peers.set(f, v)?,
                "--coordinator" => coords.push(pflag(&f, &v, peer(&v))?),
                "--node" => nodes.push(pflag(&f, &v, peer(&v))?),
                "--cells" => cells = parse_cells(&v)?,
                "--groups" => groups = pflag(&f, &v, v.parse())?,
                "--dead-timeout-ms" => dead_timeout = pflag(&f, &v, v.parse())?,
                "--groups-per-node" => split = pflag(&f, &v, v.parse())?,
                "--racks" => placement.racks = pflag(&f, &v, v.parse())?,
                "--placement-cores" => {
                    placement.cores = pflag(&f, &v, v.parse())?;
                    if !(1..=1024).contains(&placement.cores) {
                        return Err("--placement-cores must be 1..=1024".into());
                    }
                }
                _ => return Err(format!("unknown flag {f} {v}\n{USAGE}").into()),
            }
        }
        if let Some(n) = ordinal {
            id = coords.get(n).map_or(0, |c| c.0);
        }
        if id == 0 || !coords.iter().any(|c| c.0 == id) {
            return Err(format!("--id must be a nonzero --coordinator entry\n{USAGE}").into());
        }
        if groups == 0 {
            groups = (8 * nodes.len().max(1) as u32).max(cells);
        }
        if groups < cells || groups >= 1 << 24 {
            return Err("--groups must be at least --cells and less than 2^24".into());
        }
        let seeds_only = peers.seeds_only;
        let auth = peers.auth(tls, Role::Coordinator, id)?;
        let cfg = Config {
            coords: coords.iter().map(|c| c.0).collect(),
            nodes: nodes.iter().map(|n| n.0).collect(),
            addrs: nodes.iter().map(|n| n.1.clone()).collect(),
            groups,
            chunk: coord::CHUNK,
            seq_lease: coord::SEQ_LEASE,
            dead_timeout,
            split,
        };
        let mut peers = HashMap::new();
        let roles = (coords.iter().map(|c| (Role::Coordinator, c)))
            .chain(nodes.iter().map(|n| (Role::Node, n)));
        for (r, (id, addr)) in roles {
            if peers.insert(*id, (r, addr.clone())).is_some() {
                return Err(format!("duplicate peer id {id}").into());
            }
        }
        crate::store::disk::create_dir_durable(&data)?;
        let lock = Arc::new(crate::store::disk::lock_dir(&data)?);
        let mut workers = Vec::new();
        let seed = SystemTime::UNIX_EPOCH.elapsed()?.as_nanos() as u64 ^ (u64::from(id) << 40);
        for (cell, dir) in (0..).zip(register_dirs(&data, cells)?) {
            let durable = load(&dir)?;
            let rng = Rng(seed ^ u64::from(cell));
            let mut c = Coordinator::new_cell(id, cfg.clone(), durable.as_ref(), rng, cell, cells);
            c.encode_broadcasts();
            c.placement = placement;
            workers.push((dir, c));
        }
        pin_id(&data, "coordinator-id", id)?;
        let n = peers.len();
        let (mut net, rx) = Net::start(id, listen, peers, auth, true).await?;
        net.seeds_only = seeds_only;
        eprintln!("tenon coordinator {id} listening on {listen}, {n} peers, {cells} cells");
        let start = Instant::now();
        let ready: Vec<_> = (0..cells).map(|_| Arc::new(AtomicU64::new(0))).collect();
        let leases = ready.clone();
        tenon_client::metrics::serve(move |out| {
            use std::fmt::Write;
            tenon_client::metrics::header(out, "tenon_coordinator_ready", "gauge");
            let now = start.elapsed().as_millis() as u64;
            for (cell, until) in leases.iter().enumerate() {
                let ready = now < until.load(Ordering::Relaxed);
                writeln!(out, "tenon_coordinator_ready{{cell=\"{cell}\"}} {}", u8::from(ready))
                    .unwrap();
            }
        })?;
        if let Some(a) = probes {
            let r = ready.clone();
            health(a, move || {
                let now = start.elapsed().as_millis() as u64;
                r.iter().all(|until| now < until.load(Ordering::Relaxed))
            })
            .await?;
        }
        let mut tasks = tokio::task::JoinSet::new();
        let (stop, _) = watch::channel(());
        for (cell, ((dir, c), (rx, _))) in (0..).zip(workers.into_iter().zip(inputs(cells, rx))) {
            tasks.spawn(run_cell(
                c,
                net.cell(cell, cells),
                rx,
                (dir, lock.clone()),
                start,
                ready[cell as usize].clone(),
                stop.subscribe(),
            ));
        }
        tokio::select! {
            _ = term.recv() => { stop.send_replace(()); }
            result = tasks.join_next() => {
                result.expect("at least one cell")?;
                return Err("coordinator worker stopped unexpectedly".into());
            }
        }
        while let Some(result) = tasks.join_next().await {
            result?;
        }
        Ok(())
    }

    async fn run_cell(
        mut c: Coordinator,
        net: Net,
        mut rx: Input,
        (data, lock): (PathBuf, Arc<std::fs::File>),
        start: Instant,
        ready: Arc<AtomicU64>,
        mut term: watch::Receiver<()>,
    ) {
        let now = || start.elapsed().as_millis() as u64;
        let id = c.id;
        let (mut disk, mut done, _h) = disk_thread(Some(data), Some(lock));
        let send = |sends: Vec<(u32, Msg)>| {
            if let [(n, m)] = sends.as_slice() {
                let b = match m {
                    Msg::Encoded(b) => b.clone(),
                    _ => repl::encode(m),
                };
                _ = net.send(*n, b);
                return;
            }
            // One queue entry per peer: a busy sequencer answers thousands of requests per batch.
            let mut to = HashMap::<u32, Vec<bytes::Bytes>>::new();
            // Broadcasts are already encoded. Also share replies to stale heartbeats.
            let mut last: Option<(&coord::ClusterState, bytes::Bytes)> = None;
            for (n, m) in &sends {
                let b = match (m, &last) {
                    (Msg::Encoded(b), _) => b.clone(),
                    (Msg::State(s), Some((p, b))) if *p == s => b.clone(),
                    (Msg::State(s), ..) => last.insert((s, repl::encode(m))).1.clone(),
                    _ => repl::encode(m),
                };
                to.entry(*n).or_default().push(b);
            }
            to.into_iter().for_each(|(n, fs)| _ = net.send_all(n, fs))
        };
        let mut peers = NodePeers::default();
        let mut ticker = tokio::time::interval(TICK);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut exit = None;
        loop {
            let acts = tokio::select! {
                frame = rx.recv() => {
                    let Some(first) = frame else { return };
                    // Open transport also authenticates returning tombstones and joining nodes.
                    let m = inbound(first, &mut rx)
                        .filter_map(|(from, f)| Some((from, repl::decode(&f)?)));
                    m.flat_map(|(from, m)| {
                        let t = now();
                        if matches!(m, Msg::Heartbeat { .. }) && let Some(s) = &c.state {
                            peers.heartbeat(t, from, s);
                        }
                        c.handle(t, from, m)
                    }).collect()
                }
                Some((lease, sends, until)) = done.recv() => {
                    disk.done(c.seq());
                    if exit.is_none() && let Some(until) = until {
                        ready.store(until, Ordering::Relaxed);
                    }
                    send(live(now(), lease, sends));
                    continue;
                }
                _ = ticker.tick() => c.tick(now()),
                _ = term.changed(), if exit.is_none() => {
                    // Exit once deposed, else after 2 s (the others then outwait the lease).
                    c.step_down();
                    ready.store(0, Ordering::Relaxed);
                    exit = Some(now() + 2_000);
                    continue;
                }
            };
            let (d, mut sends) = execute(id, now(), &mut c, acts);
            // Install a returning node's route before releasing even an immediate State reply.
            if let Some(s) = &c.state {
                peers.sync(now(), s, &net, id);
            }
            send(disk.early(c.seq(), &mut sends));
            // Lease renewals broadcast register rounds even on an idle cluster. Require
            // a durable voter write this boot; State alone can arrive on a stalled disk.
            // Carry the original expiry so delayed completions cannot refresh it.
            let until = d.as_ref().map(|_| c.ready_until());
            if let Some((_, s, _)) = disk.submit(d, (c.seq().3, sends, until), c.seq()) {
                send(s);
            }
            if let Some(t) = exit.as_mut() {
                if !c.on {
                    *t = (*t).min(now() + 100); // time to send the ownerless state
                }
                if now() >= *t {
                    return;
                }
            }
        }
    }

    #[cfg(test)]
    include!("../tests/unit/coordinator.rs");
}

pub mod net {
    //! Node<->node and node<->coordinator transport: TLS with the cluster CA, one lazily connected
    //! TCP stream per peer, length-prefixed opaque frames.
    //! Peer identity: a peer certificate's CN is `tenon:node:<id>` or `tenon:coordinator:<id>`, where
    //! `<id>` is the `u32` peer id used by the replication protocols. API-user client certificates use
    //! a bare user CN, so they can never be accepted as peers. Peer certificates must chain to the
    //! cluster CA and carry SAN `DNS:tenon` (the fixed TLS server name; the CN is the identity).
    //! Outbound peers are checked against the id expected for that address; inbound peers authenticate
    //! their id by JWT or client certificate (coordinators are static; nodes follow `set_peers`).
    //! A CN may also name a node ordinal (`tenon:node:@3`, covering 1003, 2003, ...) or a whole
    //! role (`tenon:node:*`). After the TLS handshake both sides name their id (4 bytes, big endian),
    //! which the certificate must cover. Coordinators also accept unknown (joining or removed) node
    //! ids: the coordinator filters their messages. Addresses are `HOST:PORT`, resolved at each connect.
    //! With a peer issuer the dialer instead sends a length-prefixed JWT after verifying
    //! the TLS server. The receiver closes before expiration, including when idle.

    use crate::authn::{load_certs, load_key, load_roots};
    use bytes::{Buf, BufMut, Bytes};
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::server::WebPkiClientVerifier;
    use rustls::{ClientConfig, RootCertStore, ServerConfig};
    use std::collections::HashMap;
    use std::io::{self, ErrorKind};
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, OnceLock, RwLock};
    use std::time::{Duration, Instant};
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::runtime::Handle;
    use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
    use tokio::task::AbortHandle;
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    /// Largest frame payload accepted: 16 MiB objects plus protocol overhead.
    pub const MAX_FRAME: usize = 64 << 20;
    const QUEUE: usize = 1 << 14; // entries per outbound peer (one per send_all)
    const OUT: usize = 64 << 20; // queued payload and cell tag bytes per outbound peer
    const BATCH: usize = 256 << 10; // bytes per batched write+flush
    const READ_BUF: usize = 256 << 10; // bytes per socket read under TLS
    const HANDSHAKE: Duration = Duration::from_secs(5);
    const HANDSHAKES: usize = 64; // concurrent unauthenticated inbound handshakes
    const UNKNOWN: usize = 64; // concurrent connections from unregistered (open) node ids
    const PREALLOC: usize = 1 << 20;
    // Bytes of a connection's received frames buffered (until consumed) before its reader blocks.
    // Per connection, so a slow or hostile peer stalls only itself; unregistered (open) peers share
    // one. Total: at most (peers + 1) x this.
    const INBOUND: usize = MAX_FRAME;
    const BACKOFF: Duration = Duration::from_millis(50);
    const BACKOFF_MAX: Duration = Duration::from_secs(2);
    // Unacknowledged writes fail after this: a restarted peer may have a new address (a pod), and
    // its old one silently drops packets.
    const UNACKED: Duration = Duration::from_secs(5);
    const PEER_NAME: &str = "tenon"; // peer certs carry subjectAltName=DNS:tenon

    /// Certificate, key and cluster CA file paths.
    #[derive(Clone, Default)]
    pub struct Tls {
        pub cert: String,
        pub key: String,
        pub ca: String,
    }

    impl Tls {
        fn roots(&self) -> io::Result<RootCertStore> {
            let _ = rustls::crypto::ring::default_provider().install_default();
            let mut roots = RootCertStore::empty();
            for c in load_roots(&self.ca).map_err(io::Error::other)? {
                roots.add(c).map_err(io::Error::other)?;
            }
            Ok(roots)
        }

        /// Client config: trusts only `ca`, authenticates with `cert`/`key` (also `tenon admin`).
        pub fn client(&self) -> io::Result<ClientConfig> {
            ClientConfig::builder()
                .with_root_certificates(self.roots()?)
                .with_client_auth_cert(load_certs(&self.cert)?, load_key(&self.key)?)
                .map_err(io::Error::other)
        }

        /// Fails unless the leaf CN covers this process's role and id.
        pub fn check_id(&self, role: Role, id: u32) -> io::Result<()> {
            let cn =
                load_certs(&self.cert)?.first().map(|c| crate::authn::identity(c.as_ref()).user);
            if covers(cn.as_deref().and_then(parse_cn), role, id) {
                return Ok(());
            }
            let role = match role {
                Role::Node => "node",
                Role::Coordinator => "coordinator",
            };
            Err(io::Error::other(format!(
                "certificate {} has CN {:?}, expected a CN covering tenon:{role}:{id}",
                self.cert,
                cn.unwrap_or_default()
            )))
        }

        fn server(&self) -> io::Result<ServerConfig> {
            let v = WebPkiClientVerifier::builder(Arc::new(self.roots()?)).build();
            ServerConfig::builder()
                .with_client_cert_verifier(v.map_err(io::Error::other)?)
                .with_single_cert(load_certs(&self.cert)?, load_key(&self.key)?)
                .map_err(io::Error::other)
        }
    }

    /// A peer's role; part of its identity (the CN), so a node can never act as a coordinator.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub enum Role {
        Node,
        Coordinator,
    }

    pub enum Auth {
        Tls(Tls),
        Jwt(Tls, Arc<Jwt>),
    }

    #[derive(Debug, PartialEq)]
    pub(crate) enum PeerId {
        Exact(u32),
        Ordinal(u32),
        /// Only valid in a certificate, never a JWT grant.
        Wildcard,
    }

    fn node_ordinal(id: u32) -> Option<u32> {
        (id >= 1000).then_some(id % 1000)
    }

    pub struct Jwt {
        pub(crate) oidc: Arc<crate::authn::Oidc>,
        pub(crate) token: tenon_client::Token,
        pub(crate) allow: Vec<(Role, PeerId, String)>,
    }

    impl Jwt {
        pub(crate) async fn credential(&self) -> io::Result<Arc<str>> {
            let token = self.token.get(None).await?;
            // Local expiration is only a cache hint. The receiver always verifies the JWT.
            if let Ok((_, claims, _)) = crate::authn::parse_jwt(&token)
                && claims["exp"].as_u64().is_some_and(|exp| exp <= UnixTime::now().as_secs() + 10)
            {
                return self.token.get(Some(&token)).await;
            }
            Ok(token)
        }

        pub(crate) fn allows(&self, v: &crate::authn::Verified, role: Role, id: u32) -> bool {
            self.allow.iter().any(|(r, n, user)| {
                if *r != role || user != &v.identity.user {
                    return false;
                }
                match n {
                    PeerId::Exact(n) => *n == id,
                    PeerId::Ordinal(n) => node_ordinal(id) == Some(*n),
                    PeerId::Wildcard => false,
                }
            })
        }
    }

    /// Peer CNs and --peer-allow use canonical decimal ids and node ordinals.
    pub(crate) fn parse_cn(cn: &str) -> Option<(Role, PeerId)> {
        let (r, s) = match cn.strip_prefix("tenon:node:") {
            Some(s) => (Role::Node, s),
            None => (Role::Coordinator, cn.strip_prefix("tenon:coordinator:")?),
        };
        if s == "*" {
            return Some((r, PeerId::Wildcard));
        }
        let ordinal = s.strip_prefix('@');
        let s = ordinal.unwrap_or(s);
        let canonical = s.bytes().all(|b| b.is_ascii_digit()) && (s == "0" || !s.starts_with('0'));
        let n = s.parse().ok().filter(|_| canonical)?;
        let id = match ordinal {
            None => PeerId::Exact(n),
            Some(_) if r == Role::Node && n < 1000 => PeerId::Ordinal(n),
            _ => return None,
        };
        Some((r, id))
    }

    /// Peer identity from a verified chain (leaf first), via the CN convention above.
    fn id_of(chain: Option<&[CertificateDer<'static>]>) -> Option<(Role, PeerId)> {
        parse_cn(&crate::authn::identity(chain?.first()?.as_ref()).user)
    }

    fn covers(cn: Option<(Role, PeerId)>, role: Role, id: u32) -> bool {
        cn.is_some_and(|(r, i)| {
            r == role
                && match i {
                    PeerId::Exact(n) => id == n,
                    PeerId::Ordinal(n) => node_ordinal(id) == Some(n),
                    PeerId::Wildcard => true,
                }
        })
    }

    const MAX_TOKEN: usize = 16 << 10;

    async fn receive_token(
        io: &mut (impl AsyncRead + Unpin),
        jwt: &Jwt,
    ) -> io::Result<crate::authn::Verified> {
        let len = io.read_u32().await? as usize;
        if len > MAX_TOKEN {
            return Err(io::Error::other("peer token too large"));
        }
        let mut token = vec![0; len];
        io.read_exact(&mut token).await?;
        let token = std::str::from_utf8(&token).map_err(io::Error::other)?;
        jwt.oidc.verified(token, UnixTime::now().as_secs()).map_err(io::Error::other)
    }

    /// Appends frames shorter than `BATCH` to `buf`; a frame that fills a batch on its own is
    /// written straight from its queued bytes after `buf` and its length prefix. Returns whether a
    /// frame went direct.
    async fn put(
        io: &mut (impl AsyncWrite + Unpin),
        buf: &mut Vec<u8>,
        (tag, frames, _permit): Queued,
    ) -> io::Result<bool> {
        let mut direct = false;
        let tag = tag.as_slice().as_flattened();
        for f in frames {
            buf.extend_from_slice(&((tag.len() + f.len()) as u32).to_be_bytes());
            buf.extend_from_slice(tag);
            if f.len() < BATCH {
                buf.extend_from_slice(&f);
                continue;
            }
            io.write_all(buf).await?;
            buf.clear();
            io.write_all(&f).await?;
            direct = true;
        }
        Ok(direct)
    }

    struct Held {
        body: Vec<u8>,
        _permit: OwnedSemaphorePermit,
        _queued: Option<Unconsumed>,
    }

    /// Counts a connection's frames not yet consumed from the queue.
    struct Unconsumed(Arc<AtomicUsize>);

    impl Unconsumed {
        fn new(n: &Arc<AtomicUsize>) -> Self {
            n.fetch_add(1, Ordering::Relaxed);
            Unconsumed(n.clone())
        }
    }

    impl Drop for Unconsumed {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::Release);
        }
    }

    impl AsRef<[u8]> for Held {
        fn as_ref(&self) -> &[u8] {
            &self.body
        }
    }

    /// Reads one frame, reserving its bytes from `budget` before reading the body; `None` if the
    /// peer closed (possibly mid-frame) or sent more than `MAX_FRAME`.
    async fn read(
        r: &mut (impl AsyncRead + Unpin),
        budget: &Arc<Semaphore>,
    ) -> Option<(Vec<u8>, OwnedSemaphorePermit)> {
        let mut hdr = [0u8; 4];
        r.read_exact(&mut hdr).await.ok()?;
        let len = u32::from_be_bytes(hdr) as usize;
        (len <= MAX_FRAME).then_some(())?;
        let p = budget.clone().acquire_many_owned(len.max(1) as u32).await.ok()?;
        // Grow as bytes arrive: a header alone must not commit `len` bytes of memory.
        // Stop at the known length: `read_to_end` can grow the vector to probe for EOF.
        let mut body = Vec::with_capacity(len.min(PREALLOC)).limit(len);
        while body.has_remaining_mut() {
            match r.read_buf(&mut body).await {
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Ok(0) | Err(_) => return None,
                Ok(_) => {}
            }
        }
        Some((body.into_inner(), p))
    }

    /// 0xff is reserved by bincode's varint codec: a tagged frame cannot be decoded as a
    /// single-cell protocol message. Version, last cell index and cell index follow it.
    type Tag = [u8; 4];

    /// Keep the tag separate until writing the length prefix: large payloads go straight
    /// from the original Bytes to TLS, and a broadcast can still share one encoding.
    type Queued = (Option<Tag>, Vec<Bytes>, OwnedSemaphorePermit);

    /// A consumer's fast path, run by the authenticated peer's reader. False: queue as usual.
    /// The frame holds its share of the connection's budget until every clone is dropped.
    type Intercept = dyn Fn(u32, &Bytes) -> bool + Send + Sync;

    /// Aborts its task when dropped (replaced or removed peer, dropped `Net`).
    struct Abort(AbortHandle);

    impl Drop for Abort {
        fn drop(&mut self) {
            self.0.abort();
        }
    }

    struct Peer {
        role: Role,
        addr: String,
        q: mpsc::Sender<Queued>,
        out: Arc<Semaphore>,
        _outbound: Abort,
        /// At most one inbound connection per peer: a new one replaces (aborts) the old one.
        inbound: Option<Abort>,
    }

    /// All cells share the listener, connections, queue budgets and receive interceptor.
    /// Dropping the last handle stops accepting and closes the connections.
    #[derive(Clone)]
    pub struct Net {
        /// Cold restore: set on the base handle before cloning or creating cell handles.
        pub seeds_only: bool,
        mesh: Arc<Mesh>,
        tag: Option<Tag>,
    }

    struct Mesh {
        me: u32,
        peers: Arc<RwLock<HashMap<u32, Peer>>>,
        routes: Mutex<Vec<HashMap<u32, String>>>,
        client: Arc<ClientConfig>,
        jwt: Option<Arc<Jwt>>,
        rt: Handle,
        intercept: Arc<OnceLock<Box<Intercept>>>,
        _accept: Abort,
    }

    impl Net {
        #[cfg(test)]
        pub(crate) fn tasks(&self, id: u32) -> Option<(AbortHandle, Option<AbortHandle>)> {
            let peers = self.mesh.peers.read().unwrap();
            let p = peers.get(&id)?;
            Some((p._outbound.0.clone(), p.inbound.as_ref().map(|a| a.0.clone())))
        }

        /// A send handle for this cell. The base receiver and interceptor see the raw frames
        /// (including tags), so install only one demultiplexer per mesh.
        pub fn cell(&self, cell: u32, cells: u32) -> Net {
            assert!(cell < cells && cells <= 256);
            let tag = (cells > 1).then_some([0xff, 1, (cells - 1) as u8, cell as u8]);
            Net { tag, ..self.clone() }
        }

        /// Check the cluster's fixed cell count before dispatch. Slicing retains the transport's
        /// original allocation and its entire byte permit, including the tag.
        pub fn split(cells: u32, mut frame: Bytes) -> Option<(u32, Bytes)> {
            if cells == 1 {
                return (frame.first() != Some(&0xff)).then_some((0, frame));
            }
            let [0xff, 1, last, cell, ..] = frame[..] else { return None };
            if u32::from(last) + 1 != cells || cell > last {
                return None;
            }
            frame.advance(size_of::<Tag>());
            Some((u32::from(cell), frame))
        }

        /// Binds `listen`, accepts peers, and dials `peers` lazily. Inbound frames arrive on the
        /// returned receiver as `(peer id, payload)`; the id is authenticated, and its certificate
        /// role matches the role configured for it in `peers`. `open` (coordinators): also from
        /// unknown nodes, so a new node can ask to join (`Admin::Add`).
        pub async fn start(
            me: u32,
            listen: SocketAddr,
            peers: HashMap<u32, (Role, String)>,
            auth: Auth,
            open: bool,
        ) -> io::Result<(Net, mpsc::Receiver<(u32, Bytes)>)> {
            let (server, client, jwt) = match auth {
                Auth::Tls(tls) => (tls.server()?, Arc::new(tls.client()?), None),
                Auth::Jwt(tls, jwt) => {
                    let server = ServerConfig::builder()
                        .with_no_client_auth()
                        .with_single_cert(load_certs(&tls.cert)?, load_key(&tls.key)?)
                        .map_err(io::Error::other)?;
                    let client = ClientConfig::builder()
                        .with_root_certificates(tls.roots()?)
                        .with_no_client_auth();
                    (server, Arc::new(client), Some(jwt))
                }
            };
            let listener = TcpListener::bind(listen).await?;
            let known = Arc::new(RwLock::new(HashMap::<u32, Peer>::new()));
            let (tx, rx) = mpsc::channel(1024);
            let acceptor = TlsAcceptor::from(Arc::new(server));
            let k = known.clone();
            let shakes = Arc::new(Semaphore::new(HANDSHAKES));
            let budget = Arc::new(Semaphore::new(INBOUND));
            let unknown = Arc::new(Semaphore::new(UNKNOWN));
            let intercept = Arc::new(OnceLock::<Box<Intercept>>::new());
            let recv = intercept.clone();
            let accept_jwt = jwt.clone();
            let accept = tokio::spawn(async move {
                loop {
                    // E.g. out of fds: keep the established peers and retry.
                    let s = match listener.accept().await {
                        Ok((s, _)) => s,
                        Err(e) => {
                            eprintln!("tenon: peer accept: {e}");
                            tokio::time::sleep(Duration::from_millis(100)).await;
                            continue;
                        }
                    };
                    let Ok(permit) = shakes.clone().try_acquire_owned() else {
                        crate::stats::HANDSHAKE_FULL.fetch_add(1, Ordering::Relaxed);
                        continue; // drop the socket: too many pending handshakes
                    };
                    let _ = s.set_nodelay(true);
                    let (acceptor, known, tx, budget) =
                        (acceptor.clone(), k.clone(), tx.clone(), budget.clone());
                    let (recv, jwt, unknown) = (recv.clone(), accept_jwt.clone(), unknown.clone());
                    tokio::spawn(async move {
                        let hs = tokio::time::timeout(HANDSHAKE, async {
                            // rustls reads 4 KiB at a time: one syscall per 256 KiB instead.
                            let mut io =
                                acceptor.accept(BufReader::with_capacity(READ_BUF, s)).await?;
                            let id = io.read_u32().await?;
                            let role =
                                known.read().unwrap().get(&id).map_or(Role::Node, |p| p.role);
                            let expiry = if let Some(jwt) = &jwt {
                                let v = receive_token(&mut io, jwt).await?;
                                if !jwt.allows(&v, role, id) {
                                    return Err(io::Error::other("peer not allowed"));
                                }
                                let ttl = v.exp.saturating_sub(UnixTime::now().as_secs() + 5);
                                if ttl == 0 {
                                    return Err(io::Error::other("peer token expiring"));
                                }
                                Some(
                                    tokio::time::Instant::now()
                                        .checked_add(Duration::from_secs(ttl))
                                        .ok_or_else(|| io::Error::other("bad expiry"))?,
                                )
                            } else {
                                if !covers(id_of(io.get_ref().1.peer_certificates()), role, id) {
                                    return Err(io::Error::other("wrong peer certificate"));
                                }
                                None
                            };
                            io.write_u32(me).await?;
                            io.flush().await?;
                            io::Result::Ok((io, id, role, expiry))
                        })
                        .await;
                        drop(permit);
                        let Ok(Ok((mut io, id, role, expiry))) = hs else {
                            return;
                        };
                        // Register under the lock so concurrent removals abort the connection.
                        let mut peers = known.write().unwrap();
                        let open =
                            open && role == Role::Node && id != me && !peers.contains_key(&id);
                        let p = peers.get_mut(&id).filter(|p| id != me && p.role == role);
                        if p.is_none() && !open {
                            return;
                        }
                        // Direct dispatch starts once a handler is installed and every frame queued
                        // before it was consumed: older queued frames must not be overtaken.
                        let (queued, mut direct) = (Arc::new(AtomicUsize::new(0)), false);
                        // Unregistered peers share a budget and a bounded number of connections.
                        let (mut budget, slot) = match p {
                            Some(_) => (Arc::new(Semaphore::new(INBOUND)), None),
                            None => match unknown.try_acquire_owned() {
                                Ok(slot) => (budget, Some(slot)),
                                Err(_) => return,
                            },
                        };
                        // Give an open reader its handle under the same lock as registration.
                        let mut open = slot.map(|permit| {
                            (
                                permit,
                                Arc::new(OnceLock::<AbortHandle>::new()),
                                Arc::downgrade(&known),
                            )
                        });
                        let pending = open.as_ref().map(|(_, reader, _)| reader.clone());
                        let h = tokio::spawn(async move {
                            let receive = async {
                                while let Some((f, p)) = read(&mut io, &budget).await {
                                    if tx.is_closed() {
                                        return;
                                    }
                                    // A join or returning tombstone may now have a route. Adopt
                                    // this socket without redialing or pinning an UNKNOWN slot.
                                    if let Some((_, reader, mesh)) = &open {
                                        let Some(mesh) = mesh.upgrade() else { return };
                                        let mut peers = mesh.write().unwrap();
                                        if let Some(peer) = peers.get_mut(&id) {
                                            if peer.role != role || peer.inbound.is_some() {
                                                return; // a newer connection won
                                            }
                                            let handle =
                                                reader.get().expect("registered under lock");
                                            peer.inbound = Some(Abort(handle.clone()));
                                            budget = Arc::new(Semaphore::new(INBOUND));
                                            open = None;
                                        }
                                    }
                                    direct = direct
                                        || recv.get().is_some()
                                            && queued.load(Ordering::Acquire) == 0;
                                    // Only pre-intercept frames gate the one-way switch to direct
                                    // dispatch. Every frame still owns its byte permit until drop.
                                    let held = Bytes::from_owner(Held {
                                        body: f,
                                        _permit: p,
                                        _queued: (!direct).then(|| Unconsumed::new(&queued)),
                                    });
                                    if direct && recv.get().is_some_and(|handle| handle(id, &held))
                                    {
                                        crate::stats::DIRECT_FRAMES.fetch_add(1, Ordering::Relaxed);
                                        continue;
                                    }
                                    crate::stats::ROUTER_FRAMES.fetch_add(1, Ordering::Relaxed);
                                    if tx.send((id, held)).await.is_err() {
                                        return;
                                    }
                                }
                            };
                            if let Some(end) = expiry {
                                tokio::select! { biased; _ = tokio::time::sleep_until(end) => (), _ = receive => () }
                            } else {
                                receive.await;
                            }
                        });
                        if let Some(p) = p {
                            p.inbound = Some(Abort(h.abort_handle()));
                        } else if let Some(pending) = pending {
                            pending.set(h.abort_handle()).unwrap();
                        }
                    });
                }
            });
            let (rt, _accept) = (Handle::current(), Abort(accept.abort_handle()));
            let mesh = Arc::new(Mesh {
                me,
                peers: known,
                routes: Mutex::default(),
                client,
                jwt,
                rt,
                intercept,
                _accept,
            });
            let net = Net { mesh, tag: None, seeds_only: false };
            for (id, (role, addr)) in peers {
                net.mesh.add(id, role, addr, &mut net.mesh.peers.write().unwrap());
            }
            Ok((net, rx))
        }

        /// Installs a fast path once, for new connections. It must not block: true consumes the frame,
        /// false leaves it to the receiver. Readers call it after authentication and byte budgeting;
        /// existing connections stay queued so their older frames cannot be overtaken.
        pub fn intercept(&self, handle: impl Fn(u32, &Bytes) -> bool + Send + Sync + 'static) {
            assert!(self.mesh.intercept.set(Box::new(handle)).is_ok());
        }

        /// Replace this cell's node routes. A retiring node may still be needed by another
        /// cell (including for a returning tombstone). Serialize the snapshot change and the
        /// resulting dial/removal together; no worker can install a stale union afterwards.
        pub fn set_peers<'a>(&self, me: u32, nodes: impl Iterator<Item = (u32, &'a str)>) {
            if self.seeds_only {
                return;
            }
            let nodes = nodes.filter(|n| n.0 != me);
            let Some([_, _, last, cell]) = self.tag else {
                self.mesh.update(nodes.collect());
                return;
            };
            let mut routes = self.mesh.routes.lock().unwrap();
            if routes.is_empty() {
                // A worker still bootstrapping needs the original seeds.
                let peers = self.mesh.peers.read().unwrap();
                let seeds = peers.iter().filter(|(_, p)| p.role == Role::Node);
                let seeds = seeds.map(|(&id, p)| (id, p.addr.clone())).collect();
                routes.resize(usize::from(last) + 1, seeds);
            }
            let route = &mut routes[usize::from(cell)];
            let next = nodes.map(|(n, a)| (n, a.to_owned())).collect();
            if *route == next {
                return;
            }
            let old = std::mem::replace(route, next);
            // Prefer an actual move to a sibling's older view. Unrelated state versions
            // (e.g. lease renewals) must not keep moving the connection back and forth.
            let mut union = HashMap::new();
            let peers = self.mesh.peers.read().unwrap();
            for (&id, addr) in routes.iter().flatten() {
                let a = union.entry(id).or_insert(addr.as_str());
                if a.is_empty() || peers.get(&id).is_some_and(|p| p.addr == *addr) {
                    *a = addr;
                }
            }
            drop(peers);
            for (&id, addr) in &routes[usize::from(cell)] {
                if !addr.is_empty() && old.get(&id) != Some(addr) {
                    union.insert(id, addr);
                }
            }
            self.mesh.update(union);
        }

        /// Queues a frame without awaiting the network. Returns false for an unknown peer, a
        /// frame over budget or a full or closed queue. Queued frames survive failed dials.
        pub fn send(&self, to: u32, frame: Bytes) -> bool {
            self.send_all(to, vec![frame])
        }

        /// `send` of several frames, all or none, in one queue entry (the coordinator's every
        /// answer to a node is one).
        pub fn send_all(&self, to: u32, frames: Vec<Bytes>) -> bool {
            self.queue(to, frames, BATCH)
        }

        pub(crate) fn reply(&self, to: u32, frame: Bytes) -> bool {
            self.queue(to, vec![frame], 0)
        }

        fn queue(&self, to: u32, frames: Vec<Bytes>, reserve: usize) -> bool {
            let peers = self.mesh.peers.read().unwrap();
            peers.get(&to).is_some_and(|p| enqueue(&p.q, &p.out, self.tag, frames, reserve))
        }
    }

    impl Mesh {
        /// Empty addresses keep the existing route (bootstrap seeds).
        fn update(&self, nodes: HashMap<u32, &str>) {
            let mut peers = self.peers.write().unwrap();
            peers.retain(|id, p| p.role == Role::Coordinator || nodes.contains_key(id));
            for (id, addr) in nodes {
                let same =
                    peers.get(&id).is_some_and(|p| p.role == Role::Coordinator || p.addr == addr);
                if !same && !addr.is_empty() {
                    self.add(id, Role::Node, addr.into(), &mut peers);
                }
            }
        }

        /// Dials `id` at `addr` (replacing its outbound task, keeping its inbound connection).
        fn add(&self, id: u32, role: Role, addr: String, peers: &mut HashMap<u32, Peer>) {
            let (q, r) = mpsc::channel(QUEUE);
            let (c, a) = (self.client.clone(), addr.clone());
            let t = self.jwt.clone();
            let task = self.rt.spawn(outbound(self.me, (role, id), a, c, t, r));
            let inbound = peers.remove(&id).and_then(|p| p.inbound);
            let out = Arc::new(Semaphore::new(OUT));
            let _outbound = Abort(task.abort_handle());
            peers.insert(id, Peer { role, addr, q, out, _outbound, inbound });
        }
    }

    /// Reserves the frames' bytes from the peer's budget and queues them; false if the peer is
    /// `OUT` bytes behind (or has `QUEUE` entries queued).
    fn enqueue(
        q: &mpsc::Sender<Queued>,
        out: &Arc<Semaphore>,
        tag: Option<Tag>,
        frames: Vec<Bytes>,
        reserve: usize,
    ) -> bool {
        let prefix = tag.as_slice().as_flattened().len();
        let n = frames.iter().map(|f| prefix + f.len()).sum::<usize>();
        if n > OUT {
            crate::stats::SEND_OVERSIZE.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let Ok(permit) = out.clone().try_acquire_many_owned(n.max(1) as u32) else {
            crate::stats::SEND_BYTES_FULL.fetch_add(1, Ordering::Relaxed);
            return false;
        };
        // A lagging replica can fill the queue with retransmissions. Keep a
        // batch for RPC replies: dropping a write result strands its caller
        // until timeout. A single maximum-size frame still fits an empty queue.
        if reserve != 0 && out.available_permits() < reserve.min(OUT - n) {
            crate::stats::SEND_BYTES_FULL.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let result = q.try_send((tag, frames, permit));
        if let Err(mpsc::error::TrySendError::Full(_)) = result {
            crate::stats::SEND_QUEUE_FULL.fetch_add(1, Ordering::Relaxed);
        }
        result.is_ok()
    }

    impl Drop for Mesh {
        /// Pending inbound handshakes hold the map: empty it so they find no peer.
        fn drop(&mut self) {
            self.peers.write().unwrap().clear();
        }
    }

    // A stale DNS answer may silently drop SYNs or accept TCP as a different pod. Try
    // the entire handshake per address; TcpStream::connect(host) stops at TCP success.
    async fn try_addresses<T, F: Future<Output = io::Result<T>>>(
        addrs: impl Iterator<Item = SocketAddr>,
        mut dial: impl FnMut(SocketAddr) -> F,
    ) -> io::Result<T> {
        let mut last = io::Error::other("no peer addresses");
        for addr in addrs {
            last = match tokio::time::timeout(HANDSHAKE, dial(addr)).await {
                Ok(Ok(io)) => return Ok(io),
                Ok(Err(e)) => e,
                Err(_) => io::Error::new(ErrorKind::TimedOut, "connect"),
            };
        }
        Err(last)
    }

    async fn connect(
        me: u32,
        addr: &str,
        cfg: &Arc<ClientConfig>,
        (role, id): (Role, u32),
        jwt: Option<&Arc<Jwt>>,
    ) -> io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
        let token = match jwt {
            Some(j) => Some(j.credential().await?),
            None => None,
        };
        let addrs = tokio::time::timeout(HANDSHAKE, tokio::net::lookup_host(addr))
            .await
            .map_err(|_| io::Error::new(ErrorKind::TimedOut, "peer lookup"))??;
        let token = token.as_deref();
        try_addresses(addrs, |addr| async move {
            let name = ServerName::try_from(PEER_NAME).expect("static server name");
            let tcp = TcpStream::connect(addr).await?;
            tcp.set_nodelay(true)?;
            socket2::SockRef::from(&tcp).set_tcp_user_timeout(Some(UNACKED))?;
            let mut io = TlsConnector::from(cfg.clone()).connect(name, tcp).await?;
            if !covers(id_of(io.get_ref().1.peer_certificates()), role, id) {
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    "wrong server certificate",
                ));
            }
            io.write_u32(me).await?;
            if let Some(t) = token {
                if t.len() > MAX_TOKEN {
                    return Err(io::Error::other("peer token too large"));
                }
                io.write_u32(t.len() as u32).await?;
                io.write_all(t.as_bytes()).await?;
            }
            io.flush().await?;
            if io.read_u32().await? != id {
                return Err(io::Error::other("unexpected peer id"));
            }
            Ok(io)
        })
        .await
    }

    /// One task per peer: dial on first use, batch queued frames, reconnect with exponential backoff.
    /// A failed connect keeps the frame and the rest of the queue; a failed write loses only the
    /// in-flight batch. Nothing queued is discarded, so a reconnect cannot swallow a `Forward`/`Reply`.
    async fn outbound(
        me: u32,
        id: (Role, u32),
        addr: String,
        cfg: Arc<ClientConfig>,
        jwt: Option<Arc<Jwt>>,
        mut rx: mpsc::Receiver<Queued>,
    ) {
        let mut backoff = BACKOFF;
        // A joining node can fail hundreds of times per second; log each peer at most once per 10 s.
        let (mut logged, mut suppressed) = (Instant::now(), 0u32);
        let mut quiet = |what: &str, e: &dyn std::fmt::Display| {
            if logged.elapsed() < Duration::from_secs(10) {
                suppressed += 1;
                return;
            }
            if suppressed > 0 {
                eprintln!("tenon: peer {id:?} {suppressed} failures suppressed");
                suppressed = 0;
            }
            eprintln!("tenon: peer {id:?} {what}: {e}");
            logged = Instant::now();
        };
        let mut next = None;
        while let Some(mut f) = match next.take() {
            Some(f) => Some(f),
            None => rx.recv().await,
        } {
            let io = loop {
                match connect(me, &addr, &cfg, id, jwt.as_ref()).await {
                    Ok(io) => break io,
                    Err(e) => {
                        crate::stats::DIAL_FAILURES.fetch_add(1, Ordering::Relaxed);
                        if backoff == BACKOFF {
                            quiet("connect failed", &e);
                        }
                    }
                }
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(BACKOFF_MAX);
            };
            backoff = BACKOFF;
            // The peer never writes after the handshake: anything read (EOF after a restart, a
            // reset) means the connection is gone, so redial before writing into it.
            let (mut rd, mut io) = tokio::io::split(io);
            let closed = async move {
                let _ = rd.read(&mut [0u8; 1]).await;
            };
            tokio::pin!(closed);
            let mut buf = Vec::with_capacity(BATCH);
            loop {
                // Poll `closed` without arming a timer: even a zero-duration sleep can wait for the next
                // timer tick (about 1 ms here) before the frame is written.
                if tokio::select! {
                    biased;
                    _ = &mut closed => true,
                    _ = std::future::ready(()) => false,
                } {
                    next = Some(f);
                    break;
                }
                buf.clear();
                if buf.capacity() > 4 * BATCH {
                    buf = Vec::with_capacity(BATCH);
                }
                let w = async {
                    let mut direct = put(&mut io, &mut buf, f).await?;
                    if rx.is_empty() {
                        // Let the frames being produced right now join this write: a write (a
                        // syscall and packets on both ends) per frame is the mesh's main cost under
                        // load.
                        tokio::task::yield_now().await;
                    }
                    while !direct
                        && buf.len() < BATCH
                        && let Ok(g) = rx.try_recv()
                    {
                        direct |= put(&mut io, &mut buf, g).await?;
                    }
                    io.write_all(&buf).await?;
                    io.flush().await
                };
                if let Err(e) = w.await {
                    quiet("write failed", &e);
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(BACKOFF_MAX);
                    break;
                }
                let g = tokio::select! {
                    biased;
                    _ = &mut closed => break,
                    g = rx.recv() => g,
                };
                let Some(g) = g else { return };
                f = g;
            }
        }
    }

    #[cfg(test)]
    include!("../tests/unit/net.rs");
}

pub mod repl {
    //! Sans-IO replication state machines. Drivers (runtime or `sim`) execute the returned actions
    //! in order; a `Persist` must be durable before any later `Send` in the same batch is performed.

    pub mod coord;
    pub mod group;
    pub mod host;
    pub mod register {
        //! CASPaxos register (Rystsov 2018). The value is opaque bytes; the empty value is the initial
        //! state. A proposal is a change function; a read is the identity change. Every proposal runs
        //! prepare + accept (2 RTT); a change returning `Err` still writes back the value it observed so
        //! the error is linearizable.

        use super::{Action, NodeId, Rng, bug};
        use serde::{Deserialize, Serialize};
        use std::collections::{BTreeMap, VecDeque};

        /// (counter, proposer, incarnation nonce). `(0, 0, 0)` means "nothing accepted"; real ballots
        /// have counter >= 1. The nonce (random per proposer start) keeps a restarted proposer, whose
        /// counter restarts at 0, from mistaking replies addressed to its previous incarnation for its own.
        pub type Ballot = (u64, NodeId, u64);
        pub type Change = Box<dyn ChangeFn>;
        pub trait ChangeFn: Fn(&[u8]) -> Result<Vec<u8>, String> + Send {}
        impl<F: Fn(&[u8]) -> Result<Vec<u8>, String> + Send> ChangeFn for F {}
        impl std::fmt::Debug for dyn ChangeFn {
            fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("Change")
            }
        }
        pub type Outcome = Result<Vec<u8>, String>;
        pub type Act = Action<Msg, Acceptor, Outcome>;

        /// Proposer phase timeout (virtual time units); backoff is uniform in `1..=TIMEOUT`. The phase
        /// timeout doubles per late reply (to an earlier ballot; cap 4x) and halves per decision, so
        /// acceptors that persist (fsync) slower than TIMEOUT/2 cannot livelock the register.
        /// A 100 ms timeout let renewals under 60 ms persists time out, ending as UNKNOWN
        /// with no lease, so the sequencer lapsed for seconds.
        pub const TIMEOUT: u64 = 250;
        const MAX_PREPARE: u64 = 4 * TIMEOUT;
        // With ±4% clock drift the fastest joiner can advance 1040/960 times
        // as far as the slowest proposer. Leave 10% including ms rounding.
        const RECOVERY_WAIT: u64 = MAX_PREPARE + MAX_PREPARE / 10;
        /// Error for a proposal whose outcome is unknown (it may or may not have been applied).
        pub const UNKNOWN: &str = "outcome unknown";

        #[derive(Clone, Debug, Serialize, Deserialize)]
        pub enum Msg {
            Prepare(Ballot),
            /// (prepare ballot, acceptor incarnation, accepted ballot, accepted value)
            Promise(Ballot, u64, Ballot, #[serde(with = "serde_bytes")] Vec<u8>),
            Accept(Ballot, #[serde(with = "serde_bytes")] Vec<u8>),
            /// (ballot, acceptor incarnation)
            Accepted(Ballot, u64),
            /// (rejected ballot, promised ballot)
            Nack(Ballot, Ballot),
            /// Join (`Node`), tagged with the joiner's incarnation nonce: do you list me as a voter?
            Probe(u64),
            /// List me as a voter (persisted before the answer).
            Enlist(u64),
            /// (nonce, whether the sender lists the joiner, whether the sender may have voted: it has
            /// enlisted or recovered)
            Listed(u64, bool, bool),
        }

        /// Where an acceptor is in joining the register (`Node`); a missing file (a fresh or a wiped
        /// disk) is `Probe`. Only a `Vote` acceptor answers Prepare and Accept.
        #[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
        pub enum Join {
            #[default]
            Probe,
            /// No other acceptor listed it: it never voted.
            Enlist,
            Vote,
        }

        /// Acceptor; the whole struct is its durable state.
        #[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
        pub struct Acceptor {
            pub promise: Ballot,
            pub accepted: Ballot,
            #[serde(with = "serde_bytes")]
            pub value: Vec<u8>,
            /// Acceptors that enlisted here: they may have voted. The local ID
            /// records completion of a quorum-witnessed join (absent on old disks).
            pub voters: Vec<NodeId>,
            pub join: Join,
            /// This process's (`Node`): an accept counts only from the promise's incarnation, as a wipe
            /// in between forgets the promise.
            #[serde(skip)]
            pub inc: u64,
        }

        impl Acceptor {
            /// An empty one that votes from the start (enlisted at genesis).
            pub fn voter() -> Self {
                Acceptor { join: Join::Vote, ..Default::default() }
            }

            pub fn handle(&mut self, from: NodeId, msg: Msg) -> Vec<Act> {
                // Prepare requires a strictly higher ballot so a restarted proposer that reuses a
                // counter can never complete phase 1 with an already-used ballot.
                let msg = match msg {
                    // During Probe we may have inferred this entry from a peer's
                    // Listed response without persisting the join yet.
                    Msg::Enlist(n) if self.join == Join::Probe || !self.voters.contains(&from) => {
                        if !self.voters.contains(&from) {
                            self.voters.push(from);
                        }
                        Msg::Listed(n, true, self.join != Join::Probe)
                    }
                    Msg::Probe(n) | Msg::Enlist(n) => {
                        let msg =
                            Msg::Listed(n, self.voters.contains(&from), self.join != Join::Probe);
                        return vec![Action::Send { to: from, msg }];
                    }
                    _ if self.join != Join::Vote && !bug(206) => return vec![],
                    Msg::Prepare(b) if b > self.promise => {
                        self.promise = b;
                        Msg::Promise(b, self.inc, self.accepted, self.value.clone())
                    }
                    Msg::Accept(b, v) if b >= self.promise => {
                        (self.promise, self.accepted, self.value) = (b, b, v);
                        Msg::Accepted(b, self.inc)
                    }
                    Msg::Prepare(b) | Msg::Accept(b, _) => {
                        let msg = Msg::Nack(b, self.promise);
                        return vec![Action::Send { to: from, msg }];
                    }
                    _ => return vec![],
                };
                vec![Action::Persist(self.clone()), Action::Send { to: from, msg }]
            }
        }

        #[derive(Clone, Copy, Debug, PartialEq)]
        enum Phase {
            Backoff,
            Prepare,
            Accept,
        }

        /// Proposer; all state is volatile. Proposals are run one at a time in FIFO order; an empty
        /// queue means idle.
        #[derive(Debug)]
        pub struct Proposer {
            id: NodeId,
            nonce: u64,
            peers: Vec<NodeId>,
            rng: Rng,
            counter: u64,
            queue: VecDeque<(u64, Change)>,
            phase: Phase,
            ballot: Ballot,
            deadline: u64,
            timeout: u64,
            /// Promisers (id, incarnation); in the accept phase, those yet to accept.
            votes: Vec<(NodeId, u64)>,
            best: (Ballot, Vec<u8>),
            result: Option<Outcome>,
        }

        impl Proposer {
            pub fn new(id: NodeId, peers: Vec<NodeId>, mut rng: Rng) -> Self {
                Proposer {
                    id,
                    nonce: rng.next_u64(),
                    peers,
                    rng,
                    counter: 0,
                    queue: VecDeque::new(),
                    phase: Phase::Backoff,
                    ballot: (0, 0, 0),
                    deadline: 0,
                    timeout: TIMEOUT,
                    votes: vec![],
                    best: ((0, 0, 0), vec![]),
                    result: None,
                }
            }

            pub fn propose(&mut self, now: u64, id: u64, change: Change) -> Vec<Act> {
                self.queue.push_back((id, change));
                if self.queue.len() == 1 { self.start(now) } else { vec![] }
            }

            pub fn tick(&mut self, now: u64) -> Vec<Act> {
                match self.phase {
                    _ if self.queue.is_empty() || now < self.deadline => vec![],
                    Phase::Backoff => self.start(now),
                    _ => self.backoff(now),
                }
            }

            pub fn handle(&mut self, now: u64, from: NodeId, msg: Msg) -> Vec<Act> {
                let quorum = self.peers.len() / 2 + 1;
                match msg {
                    // Not past the deadline (e.g. after a pause): a wiped acceptor's recovery waits out
                    // ballots it promised before the wipe (`Node::join`).
                    Msg::Promise(b, inc, ab, v)
                        if b == self.ballot
                            && now < self.deadline
                            && self.vote(Phase::Prepare, (from, inc)) =>
                    {
                        if ab > self.best.0 {
                            self.best = (ab, v);
                        }
                        if self.votes.len() < quorum {
                            return vec![];
                        }
                        let r = (self.queue[0].1)(&self.best.1);
                        let v = r.clone().unwrap_or_else(|_| self.best.1.clone());
                        self.result = Some(r);
                        (self.phase, self.deadline) = (Phase::Accept, now + self.timeout);
                        self.broadcast(Msg::Accept(self.ballot, v))
                    }
                    Msg::Accepted(b, inc)
                        if b == self.ballot && self.vote(Phase::Accept, (from, inc)) =>
                    {
                        if !self.votes.is_empty() {
                            return vec![];
                        }
                        let (id, _) = self.queue.pop_front().unwrap();
                        self.timeout = (self.timeout / 2).max(TIMEOUT);
                        let result = self.result.take().unwrap();
                        let mut out = vec![Action::Done { id, result }];
                        self.phase = Phase::Backoff;
                        if !self.queue.is_empty() {
                            out.extend(self.start(now));
                        }
                        out
                    }
                    // A Nack is a non-vote, not a rejection of the quorum: another peer may still promise
                    // or accept this ballot. Aborting on the first Nack livelocked under real 3-way
                    // contention; the deadline (`tick`) retries with a higher counter instead.
                    Msg::Nack(b, p)
                        if b == self.ballot
                            && matches!(self.phase, Phase::Prepare | Phase::Accept) =>
                    {
                        self.counter = self.counter.max(p.0);
                        vec![]
                    }
                    // A reply to an earlier ballot of ours: acceptors answer slower than the timeout.
                    Msg::Promise(b, ..) | Msg::Accepted(b, _)
                        if (b.1, b.2) == (self.id, self.nonce) && b < self.ballot =>
                    {
                        self.timeout = (self.timeout * 2).min(MAX_PREPARE);
                        vec![]
                    }
                    _ => vec![],
                }
            }

            /// Counts a promise from a new acceptor, or an accept from the same incarnation of a
            /// promiser (bug 211: any).
            fn vote(&mut self, phase: Phase, (from, inc): (NodeId, u64)) -> bool {
                let i = self.votes.iter().position(|v| v.0 == from);
                match (self.phase == phase, phase, i) {
                    (true, Phase::Prepare, None) => self.votes.push((from, inc)),
                    (true, Phase::Accept, Some(i)) if self.votes[i].1 == inc || bug(211) => {
                        self.votes.remove(i);
                    }
                    _ => return false,
                }
                true
            }

            fn start(&mut self, now: u64) -> Vec<Act> {
                // a wrapped counter would livelock: fail-stop instead.
                self.counter =
                    (self.counter.checked_add(1)).expect("register ballot counter overflow");
                self.ballot = (self.counter, self.id, self.nonce);
                (self.phase, self.deadline) = (Phase::Prepare, now + self.timeout);
                self.votes.clear();
                self.best = ((0, 0, 0), vec![]);
                self.broadcast(Msg::Prepare(self.ballot))
            }

            /// Retries after a random delay. A failed accept may still have been chosen, so re-applying
            /// the change could apply it twice: report it as `UNKNOWN` instead and move to the next one.
            fn backoff(&mut self, now: u64) -> Vec<Act> {
                let mut out = vec![];
                if self.phase == Phase::Accept {
                    let (id, _) = self.queue.pop_front().unwrap();
                    let result = Err(UNKNOWN.into());
                    out.push(Action::Done { id, result });
                }
                (self.phase, self.deadline) = (Phase::Backoff, now + 1 + self.rng.below(TIMEOUT));
                out
            }

            fn broadcast(&self, msg: Msg) -> Vec<Act> {
                self.peers.iter().map(|&to| Action::Send { to, msg: msg.clone() }).collect()
            }
        }

        /// A coordinator-style node hosting one acceptor and one proposer.
        ///
        /// An acceptor without its file (a fresh or a wiped disk) must not vote: it may have forgotten
        /// promises it made. It asks every other acceptor whether it lists it as a voter. If none does it
        /// never voted: it lists those that may have (enlisted or recovered), persists that, enlists with
        /// all others (they persist it), then votes. If any does, it reads the register at a new ballot
        /// through a majority of all acceptors among the others (a full round). That majority also
        /// lists it before accepting. It adopts the ballot and value and lists all others, then votes.
        /// Recovery waits out prepare phases promised before the wipe (including drift): a ballot it promised
        /// either reached a majority by then, which the recovery round sees and outbids, or is dead.
        /// Else that ballot could still win with its pre-wipe promise and overwrite a value chosen
        /// through the recovered acceptor at a ballot in between. Genesis is all acceptors
        /// enlisting; a wiped acceptor waits for all others to be up.
        #[derive(Debug)]
        pub struct Node {
            pub acceptor: Acceptor,
            pub proposer: Proposer,
            others: Vec<NodeId>,
            /// Whether a peer has listed us this incarnation, last reply time and possible voter flag.
            /// After joining we keep only confirmed listings, for readiness after an upgrade.
            listed: BTreeMap<NodeId, (bool, u64, bool)>,
            recover: Option<Proposer>,
            resend: u64,
            /// The first tick: when this process started, at the latest.
            born: Option<u64>,
        }

        impl Node {
            pub fn new(id: NodeId, peers: Vec<NodeId>, mut acceptor: Acceptor, rng: Rng) -> Self {
                let others: Vec<_> = peers.iter().copied().filter(|&p| p != id).collect();
                if others.is_empty() {
                    acceptor.join = Join::Vote;
                }
                let proposer = Proposer::new(id, peers, rng);
                acceptor.inc = proposer.nonce;
                Node {
                    acceptor,
                    proposer,
                    others,
                    listed: BTreeMap::new(),
                    recover: None,
                    resend: 0,
                    born: None,
                }
            }

            pub fn handle(&mut self, now: u64, from: NodeId, msg: Msg) -> Vec<Act> {
                match msg {
                    // Only join() and recovered() may list our own ID.
                    Msg::Enlist(_) | Msg::Listed(..) if from == self.proposer.id => vec![],
                    // An old disk can hold a vote but lack durable witnesses.
                    // Keep answering Enlist (even on simultaneous restarts),
                    // but don't contribute to another quorum until relisted.
                    Msg::Prepare(_) | Msg::Accept(..)
                        if self.acceptor.join == Join::Vote && !self.witnessed() =>
                    {
                        vec![]
                    }
                    // Bug 210: a joiner's acceptor votes (as empty) in its own recovery round.
                    Msg::Prepare(b) | Msg::Accept(b, _)
                        if bug(210) && self.recover.as_ref().is_some_and(|r| r.ballot == b) =>
                    {
                        Acceptor::voter().handle(from, msg).split_off(1)
                    }
                    Msg::Prepare(..) | Msg::Accept(..) | Msg::Probe(_) | Msg::Enlist(_) => {
                        self.acceptor.handle(from, msg)
                    }
                    Msg::Listed(n, true, _) if n != self.proposer.nonce => {
                        if let Some(r) = &self.recover
                            && r.phase == Phase::Accept
                            && n == self.proposer.nonce.wrapping_add(r.ballot.0)
                            && r.votes.iter().any(|&(id, _)| id == from)
                        {
                            // Recovery is an identity change, so the accepted
                            // value is exactly the highest promise's value.
                            vec![Action::Send {
                                to: from,
                                msg: Msg::Accept(r.ballot, r.best.1.clone()),
                            }]
                        } else {
                            vec![]
                        }
                    }
                    // This join's (proposer nonce); while enlisting only a yes counts (a probe answer is
                    // stale).
                    Msg::Listed(n, l, voted)
                        if n == self.proposer.nonce
                            && match self.acceptor.join {
                                Join::Probe => true,
                                Join::Enlist => l,
                                // Probing peers on older versions could acknowledge
                                // an in-memory entry. Wait for a joined witness.
                                Join::Vote => l && voted,
                            } =>
                    {
                        // A wiped acceptor relists who may have voted (it lost their enlisting).
                        if self.acceptor.join == Join::Probe
                            && voted
                            && !self.acceptor.voters.contains(&from)
                            && !bug(209)
                        {
                            self.acceptor.voters.push(from);
                        }
                        // A delayed negative Probe must not erase a positive reply.
                        let answer = self.listed.entry(from).or_default();
                        // A peer still probing can answer us but cannot promise a ballot.
                        *answer = (answer.0 || l, now, voted);
                        self.join(now)
                    }
                    Msg::Listed(..) => vec![],
                    _ if self.recover.is_none() => self.proposer.handle(now, from, msg),
                    _ => {
                        let mut out = self.proposer.handle(now, from, msg.clone());
                        if let Some(r) = &mut self.recover {
                            // Retry above a steady writer's next ballot too (ties go to the higher id).
                            if let Msg::Nack(_, p) = msg {
                                r.counter = r.counter.max(p.0.saturating_add(1));
                            }
                            let acts = r.handle(now, from, msg);
                            out.extend(self.recovered(now, acts));
                        }
                        out
                    }
                }
            }

            // Recovery can't succeed without a majority *other than us*. Don't
            // keep preempting a healthy primary while a return route is broken.
            // These probes are a liveness gate; only the ballot counts as votes.
            fn reachable(&self, now: u64) -> bool {
                self.listed
                    .values()
                    .filter(|(_, at, voted)| *voted && now.saturating_sub(*at) < 4 * TIMEOUT)
                    .count()
                    > self.proposer.peers.len() / 2
            }

            /// Older recoveries could leave a voter with just one witness, even
            /// in a five-node cluster. For such disks, refresh at every restart.
            /// A voter plus f other listings survives any f simultaneous wipes.
            pub fn witnessed(&self) -> bool {
                self.acceptor.voters.contains(&self.proposer.id)
                    || self.listed.len() >= self.proposer.peers.len() / 2
            }

            pub fn tick(&mut self, now: u64) -> Vec<Act> {
                let mut out = self.proposer.tick(now);
                self.born.get_or_insert(now);
                if self.reachable(now)
                    && let Some(r) = &mut self.recover
                {
                    let acts = r.tick(now);
                    out.extend(self.recovered(now, acts));
                } else if now >= self.resend
                    && (self.acceptor.join != Join::Vote || !self.witnessed())
                {
                    self.resend = now + TIMEOUT;
                    out.extend(self.join(now));
                    let n = self.proposer.nonce;
                    let msg = match self.acceptor.join {
                        Join::Enlist | Join::Vote => Msg::Enlist(n),
                        Join::Probe => Msg::Probe(n),
                    };
                    let to = self.others.iter().filter(|o| {
                        self.listed.get(o).is_none_or(|&(_, at, _)| {
                            self.acceptor.join == Join::Probe
                                && now.saturating_sub(at) >= 2 * TIMEOUT
                        })
                    });
                    out.extend(to.map(|&to| Action::Send { to, msg: msg.clone() }));
                }
                out
            }

            fn join(&mut self, now: u64) -> Vec<Act> {
                let all = self.listed.len() == self.others.len();
                let listed = self.listed.values().any(|&(yes, ..)| yes);
                let can_recover =
                    self.born.is_some_and(|b| now > b + RECOVERY_WAIT) && self.reachable(now);
                let a = &mut self.acceptor;
                match a.join {
                    Join::Vote => vec![],
                    Join::Enlist if all => {
                        a.voters.push(self.proposer.id);
                        a.join = Join::Vote;
                        vec![Action::Persist(a.clone())]
                    }
                    _ if self.recover.is_some() => vec![],
                    Join::Probe if listed && !can_recover => vec![],
                    Join::Probe if listed && !bug(207) => {
                        // Its own acceptor does not vote: a majority of all, among the others.
                        let p = &self.proposer;
                        let mut r = Proposer::new(p.id, p.peers.clone(), Rng(p.nonce));
                        let acts = r.propose(now, 0, Box::new(|v| Ok(v.to_vec())));
                        self.recover = Some(r);
                        self.recovered(now, acts)
                    }
                    Join::Probe if all => {
                        (a.join, self.resend) = (Join::Enlist, now);
                        self.listed.clear();
                        vec![Action::Persist(a.clone())]
                    }
                    _ => vec![],
                }
            }

            /// The recovery round's actions; once it completes, the acceptor adopts its ballot and value.
            fn recovered(&mut self, now: u64, acts: Vec<Act>) -> Vec<Act> {
                let mut out = vec![];
                for a in acts {
                    match a {
                        Action::Done { result: Ok(value), .. } => {
                            let b = self.recover.take().unwrap().ballot;
                            let a = &mut self.acceptor;
                            (a.promise, a.accepted, a.value) = (b, b, value);
                            (a.voters, a.join) = (self.proposer.peers.clone(), Join::Vote);
                            self.listed.retain(|_, (yes, ..)| *yes);
                            out.push(Action::Persist(a.clone()));
                        }
                        // Unknown outcome: read again.
                        Action::Done { .. } => {
                            let r = self.recover.as_mut().unwrap();
                            // A late Listed isn't an ordinary proposer reply.
                            // Back off even if no Accept could be sent in time.
                            r.timeout = (r.timeout * 2).min(MAX_PREPARE);
                            out.extend(r.propose(now, 0, Box::new(|v| Ok(v.to_vec()))));
                        }
                        Action::Send { to, msg: Msg::Accept(b, _) } => {
                            // A wipe can interrupt the original enlistment after
                            // only one witness. Restore a quorum of listings
                            // between Promise and Accept: both must come from
                            // the same incarnation. Ballot numbers start at 1,
                            // so even a delayed Probe reply cannot count here.
                            let r = self.recover.as_mut().unwrap();
                            // Enlist and Accept each take a full round trip. Only
                            // extend phase two, never the pre-wipe Prepare bound.
                            r.deadline = now + 2 * r.timeout;
                            if r.votes.iter().any(|&(id, _)| id == to) {
                                let n = self.proposer.nonce.wrapping_add(b.0);
                                out.push(Action::Send { to, msg: Msg::Enlist(n) });
                            }
                        }
                        a => out.push(a),
                    }
                }
                out
            }
        }

        #[cfg(test)]
        include!("../tests/unit/repl_register.rs");
    }

    use bytes::Bytes;
    use serde::Serialize;
    use serde::de::DeserializeOwned;

    pub type NodeId = u32;

    #[cfg(test)]
    thread_local!(pub static BUG: std::cell::Cell<u8> = const { std::cell::Cell::new(0) });
    /// Injected-bug switch for the tests and DSTs.
    pub(crate) fn bug(_n: u8) -> bool {
        #[cfg(test)]
        return BUG.with(|b| b.get() == _n || (b.get(), _n) == (47, 48));
        #[cfg(not(test))]
        false
    }

    /// Frame codec: bincode 2 standard config, 64 MiB limit (same as `net::MAX_FRAME`). Every frame
    /// sent to a coordinator is an encoded `coord::Msg`; the register value stays JSON (see `coord`).
    pub(crate) const CODEC_LIMIT: usize = 64 << 20;

    fn codec() -> impl bincode::config::Config {
        bincode::config::standard().with_limit::<CODEC_LIMIT>()
    }

    /// The bincode limit is a decoder budget, not a bound on a growing writer.
    pub(crate) fn encoded_size<T: Serialize>(v: &T) -> Result<usize, bincode::error::EncodeError> {
        let mut size = bincode::enc::write::SizeWriter::default();
        bincode::serde::encode_into_writer(v, &mut size, codec())?;
        Ok(size.bytes_written)
    }

    pub(crate) fn encode_sized<T: Serialize>(
        v: &T,
        size: usize,
    ) -> Result<Vec<u8>, bincode::error::EncodeError> {
        let mut b = Vec::with_capacity(size);
        bincode::serde::encode_into_std_write(v, &mut b, codec())?;
        Ok(b)
    }

    /// An unencodable frame is logged and sent empty, which the receiver drops.
    /// Sized first: growing by doubling would copy a large frame several times.
    pub fn encode<T: Serialize>(v: &T) -> Bytes {
        encoded_size(v).and_then(|size| encode_sized(v, size)).map(Bytes::from).unwrap_or_else(
            |e| {
                eprintln!("tenon: dropping an unencodable {}: {e}", std::any::type_name::<T>());
                Bytes::new()
            },
        )
    }

    /// Decodes a prefix of `b`, borrowing from it, and its length.
    pub fn decode_prefix<'a, T: serde::Deserialize<'a>>(b: &'a [u8]) -> Option<(T, usize)> {
        bincode::serde::borrow_decode_from_slice(b, codec()).ok()
    }

    pub fn decode<T: DeserializeOwned>(b: &[u8]) -> Option<T> {
        bincode::serde::decode_from_slice(b, codec()).ok().map(|(v, _)| v)
    }

    #[derive(Clone, Debug, PartialEq)]
    pub enum Action<M, D, O> {
        Send { to: NodeId, msg: M },
        Persist(D),
        Done { id: u64, result: O },
    }

    /// Small deterministic RNG (splitmix64); inject a seeded one everywhere randomness is needed.
    #[derive(Clone, Debug)]
    pub struct Rng(pub u64);

    impl Rng {
        pub fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }
        /// Uniform-ish in `0..n` (0 if n == 0).
        pub fn below(&mut self, n: u64) -> u64 {
            if n == 0 { 0 } else { self.next_u64() % n }
        }
        /// True with probability `per_mille / 1000`.
        #[cfg(test)]
        pub fn chance(&mut self, per_mille: u64) -> bool {
            self.below(1000) < per_mille
        }
    }
}
