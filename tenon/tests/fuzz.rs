//! One implementation per input format. Stable `--test fuzz` replays the seeds;
//! the nightly test workspace runs one selected format per libFuzzer process.
#![cfg_attr(not(test), no_main)]

type Handler = fn(&[u8]);
const TARGETS: &[(&str, Handler)] = &[
    ("authn", authn::run),
    ("authz", authz::run),
    ("cbor", cbor::run),
    ("repl_decode", repl_decode::run),
    ("selector", selector::run),
    ("store_lsm", store_lsm::run),
    ("store_sst", store_sst::run),
    ("store_wal", store_wal::run),
];

#[cfg(not(test))]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    static RUN: std::sync::LazyLock<Handler> = std::sync::LazyLock::new(|| {
        let name = std::env::var("TENON_FUZZ_TARGET").expect("set TENON_FUZZ_TARGET");
        TARGETS
            .iter()
            .find(|(t, _)| *t == name)
            .unwrap_or_else(|| panic!("unknown target {name}"))
            .1
    });
    RUN(data);
});

#[test]
fn corpus_replay() {
    let seeds = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/seeds");
    for &(name, run) in TARGETS {
        let dir = seeds.join(name);
        let entries = std::fs::read_dir(&dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display()));
        let mut count = 0;
        for entry in entries {
            let path = entry.unwrap().path();
            let input = std::fs::read(&path).unwrap();
            if std::panic::catch_unwind(|| run(&input)).is_err() {
                panic!("panic replaying {}", path.display());
            }
            count += 1;
        }
        assert!(count > 0, "no seeds for {name}");
    }
}

mod authn {
    use serde_json::{Value, json};
    use tenon::authn::{OidcFlags, check_claims, identity, parse_jwt};

    fn b64url(b: &[u8]) -> String {
        const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::with_capacity(b.len() * 4 / 3 + 4);
        for c in b.chunks(3) {
            let n = (c[0] as u32) << 16
                | (*c.get(1).unwrap_or(&0) as u32) << 8
                | *c.get(2).unwrap_or(&0) as u32;
            out.push(A[(n >> 18) as usize & 63] as char);
            out.push(A[(n >> 12) as usize & 63] as char);
            if c.len() > 1 {
                out.push(A[(n >> 6) as usize & 63] as char);
            }
            if c.len() > 2 {
                out.push(A[n as usize & 63] as char);
            }
        }
        out
    }

    fn exercise_token(token: &str) {
        let Ok((hdr, claims, _sig)) = parse_jwt(token) else {
            return;
        };
        let aud = claims["aud"].as_str().map(str::to_string).or_else(|| {
            claims["aud"]
                .as_array()
                .and_then(|a| a.first())
                .and_then(|a| a.as_str())
                .map(str::to_string)
        });
        let variants = [
            OidcFlags {
                issuer: claims["iss"].as_str().unwrap_or_default().to_string(),
                client_id: aud.clone().unwrap_or_default(),
                ..OidcFlags::default()
            },
            OidcFlags {
                issuer: claims["iss"].as_str().unwrap_or_default().to_string(),
                client_id: aud.unwrap_or_default(),
                username_claim: hdr["uc"].as_str().map(str::to_string),
                username_prefix: hdr["up"].as_str().map(str::to_string),
                groups_claim: hdr["gc"].as_str().map(str::to_string),
                groups_prefix: hdr["gp"].as_str().unwrap_or_default().to_string(),
                ..OidcFlags::default()
            },
            OidcFlags { issuer: "other".into(), client_id: "other".into(), ..OidcFlags::default() },
        ];
        for f in &variants {
            let _ = check_claims(f, &claims, 0);
            let _ = check_claims(f, &claims, u64::MAX);
        }
    }

    pub(super) fn run(data: &[u8]) {
        // Minimal DER walk over arbitrary certificate bytes.
        let _ = identity(data);

        if let Ok(token) = std::str::from_utf8(data) {
            exercise_token(token);
            let _ = parse_jwt(&format!("{token}."));
        }

        // Structured tokens with valid base64url/JSON parts, so claims are actually parsed.
        if let Ok(v) = serde_json::from_slice::<Value>(data) {
            let hdr = v.get("hdr").cloned().unwrap_or_else(|| json!({"alg": "ES256", "kid": "k"}));
            let claims = v.get("claims").cloned().unwrap_or(v);
            let token = format!(
                "{}.{}.{}",
                b64url(hdr.to_string().as_bytes()),
                b64url(claims.to_string().as_bytes()),
                b64url(data)
            );
            exercise_token(&token);
        }
    }
}

mod authz {
    use serde_json::Value;
    use tenon::api::Identity;
    use tenon::authz::{Rbac, Request, validate_binding, validate_role};

    const IDENTITIES: &[(&str, &[&str])] = &[
        ("alice", &[]),
        ("bob", &["dev"]),
        ("admin", &["system:masters"]),
        ("system:serviceaccount:ns:sa", &["system:serviceaccounts"]),
    ];

    const VERBS: &[&str] =
        &["get", "list", "watch", "create", "update", "patch", "delete", "deletecollection"];

    const RESOURCES: &[&str] =
        &["tenonroles", "tenonrolebindings", "widgets", "tenonresourcedefinitions"];

    pub(super) fn run(data: &[u8]) {
        let Ok(v) = serde_json::from_slice::<Value>(data) else {
            return;
        };
        let (role, binding) = match &v {
            Value::Array(a) if a.len() == 2 => (&a[0], &a[1]),
            _ => (&v, &v),
        };
        let _ = validate_role(role);
        let _ = validate_binding(binding);
        let rb = Rbac::new(std::slice::from_ref(role), std::slice::from_ref(binding));

        let old = v.get("old");
        let new = v.get("new").or(Some(&v));
        let selector = [("a".to_string(), "b".to_string())];
        for (user, groups) in IDENTITIES {
            let id = Identity {
                user: (*user).into(),
                groups: groups.iter().map(|g| (*g).to_string()).collect(),
            };
            for verb in VERBS {
                for resource in RESOURCES {
                    let req = Request {
                        verb,
                        api_group: "tenon.io",
                        resource,
                        namespace: "ns",
                        name: Some("x"),
                        selector_eq: &selector,
                        old,
                        new,
                    };
                    let _ = rb.check(&id, &req);
                    let req = Request {
                        verb,
                        api_group: "demo.example.com",
                        resource: "widgets",
                        namespace: "",
                        name: None,
                        selector_eq: &[],
                        old,
                        new,
                    };
                    let _ = rb.check(&id, &req);
                }
            }
        }
    }
}

mod cbor {
    use serde_json::Value;

    pub(super) fn run(data: &[u8]) {
        // Arbitrary wire bytes: either reject cleanly or round-trip through encode.
        if let Ok(v) = tenon::api::cbor::decode(data) {
            let enc = tenon::api::cbor::encode(&v);
            let back = tenon::api::cbor::decode(&enc).expect("encoded CBOR must decode");
            assert_eq!(v, back, "CBOR decode/encode changed the value");
        }
        // Arbitrary JSON: encode then decode must preserve the value exactly.
        if let Ok(v) = serde_json::from_slice::<Value>(data) {
            let enc = tenon::api::cbor::encode(&v);
            let back = tenon::api::cbor::decode(&enc).expect("encoded CBOR must decode");
            assert_eq!(v, back, "JSON -> CBOR -> JSON changed the value");
        }
    }
}

mod repl_decode {
    //! Every peer-facing bincode frame type: arbitrary bytes must decode to `None` or a value without
    //! panicking, overflowing, or allocating beyond the 64 MiB codec limit. Run with
    //! `-rss_limit_mb=2048 -malloc_limit_mb=512` to catch oversized allocations.
    use tenon::repl::{coord, decode, group, host, register};

    pub(super) fn run(data: &[u8]) {
        let Some((&tag, body)) = data.split_first() else {
            return;
        };
        match tag % 7 {
            0 => {
                let _ = decode::<host::Frame>(body);
            }
            1 => {
                let _ = decode::<coord::Msg>(body);
            }
            2 => {
                let _ = decode::<register::Msg>(body);
            }
            3 => {
                let _ = decode::<group::Msg>(body);
            }
            4 => {
                let _ = decode::<group::Entry>(body);
            }
            5 => {
                let _ = decode::<Vec<group::Entry>>(body);
            }
            _ => {
                let _ = decode::<coord::ClusterState>(body);
            }
        }
    }
}

mod selector {
    use serde_json::json;
    use std::collections::HashMap;
    use tenon::api::selector::{Filter, percent_decode};

    pub(super) fn run(data: &[u8]) {
        let Ok(s) = std::str::from_utf8(data) else {
            return;
        };
        let obj = json!({
            "metadata": {
                "name": "n",
                "namespace": "ns",
                "labels": {"a": "b", "k": "v", "x/y": "", "empty": ""}
            }
        });
        let _ = percent_decode(s);

        let mut q = HashMap::new();
        q.insert("labelSelector".to_string(), s.to_string());
        q.insert("fieldSelector".to_string(), s.to_string());
        if let Ok(f) = Filter::parse("ns", None, &q, &[], &[]) {
            let _ = f.data_prefix("demo/widgets");
            let _ = f.matches(&obj);
            let _ = f.in_scope("ns", "n");
        }
    }
}

mod store_lsm {
    use tenon::store::fuzz::decode_manifest;
    use tenon::store::{Disk, Lsm, Mutation, Options, SimDisk};

    const MANIFEST: &str = "MANIFEST";

    fn num(data: &[u8], at: usize) -> u64 {
        let mut b = [0u8; 8];
        for (i, x) in data.iter().skip(at).take(8).enumerate() {
            b[i] = *x;
        }
        u64::from_le_bytes(b)
    }

    fn cat(_key: &[u8], base: Option<&[u8]>, ops: &[&[u8]]) -> Vec<u8> {
        let mut v = base.map(|b| b.to_vec()).unwrap_or_default();
        for op in ops {
            v.extend_from_slice(op);
        }
        v
    }

    fn keep(_key: &[u8], _value: &[u8], _horizon: u64) -> bool {
        true
    }

    fn opts() -> Options {
        let mut o = Options::new(cat, keep);
        o.memtable_bytes = 1024;
        o.sst_bytes = 1024;
        o.block_bytes = 64;
        o.cache_bytes = 1 << 12;
        o.l0_files = 1;
        o
    }

    /// Append one manifest entry: level, id, index offset/length, min/max key.
    fn entry(b: &mut Vec<u8>, level: u8, id: u64, off: u64, len: u32, min: &[u8], max: &[u8]) {
        b.push(level);
        b.extend_from_slice(&id.to_le_bytes());
        b.extend_from_slice(&off.to_le_bytes());
        b.extend_from_slice(&len.to_le_bytes());
        b.extend_from_slice(&(min.len() as u32).to_le_bytes());
        b.extend_from_slice(min);
        b.extend_from_slice(&(max.len() as u32).to_le_bytes());
        b.extend_from_slice(max);
    }

    pub(super) fn run(data: &[u8]) {
        // Multi-level, multi-run TNM3 manifest (Clock compaction).
        let mut ids = vec![num(data, 0)];
        let mut manifest = b"TNM3".to_vec();
        manifest.extend_from_slice(&0u64.to_le_bytes()); // oldest live WAL
        let n = 1 + *data.get(32).unwrap_or(&0) as usize % 4;
        let mut levels = Vec::with_capacity(n);
        for i in 0..n {
            levels.push(*data.get(24 + i).unwrap_or(&0) % 4);
        }
        let max_level = levels.iter().copied().max().unwrap_or(0);
        let clock = num(data, 80);
        manifest.extend_from_slice(&clock.to_le_bytes());
        manifest.push(max_level);
        let mut prev = clock;
        for i in 0..max_level as usize {
            let rc = num(data, 88 + i * 8).min(prev);
            manifest.extend_from_slice(&rc.to_le_bytes());
            prev = rc;
        }
        for (i, &level) in levels.iter().enumerate() {
            let id = match i {
                0 => ids[0],
                _ => num(data, 40 + i * 8),
            };
            if i > 0 {
                ids.push(id);
            }
            entry(
                &mut manifest,
                level,
                id,
                num(data, 8 + i * 8),
                num(data, 16 + i * 8) as u32,
                &data[..data.len().min(4)],
                &data[..data.len().min(8)],
            );
        }
        let crc = crc32c::crc32c(&manifest);
        manifest.extend_from_slice(&crc.to_le_bytes());
        // Any manifest we write must at least be accepted by the decoder itself.
        let _ = decode_manifest(&manifest);

        let disk = SimDisk::new(3);
        disk.create(MANIFEST).expect("create manifest");
        disk.write_at(MANIFEST, 0, &manifest).expect("write manifest");
        // Lsm::open requires the manifest's oldest live WAL to exist (it was dir-synced first).
        disk.create("wal.0").expect("create wal");
        for id in ids {
            let sst = format!("sst.{id}");
            disk.create(&sst).expect("create sst");
            disk.write_at(&sst, 0, data).expect("write sst");
        }

        if let Ok(mut lsm) = Lsm::open(Box::new(disk), opts()) {
            let _ = lsm.get(b"k");
            let _ = lsm.get(data);
            let _ = lsm.scan(b"", &[0xff], 8);
            // Flush and compact over the corrupt files (tiered merges read every run).
            for i in 0..8u8 {
                let mut k = data.to_vec();
                k.push(i);
                let _ = lsm.write(vec![Mutation::Put(k, data.to_vec())]);
                let _ = lsm.maintain();
                let _ = lsm.sync();
            }
            let _ = lsm.scan(b"", &[0xff], 8);
        }
    }
}

mod store_sst {
    use tenon::store::fuzz::{Cache, SstIter, SstMeta, decode_manifest, fuzz_decode_entries};
    use tenon::store::{Disk, SimDisk};

    fn crc_append(mut body: Vec<u8>) -> Vec<u8> {
        let crc = crc32c::crc32c(&body);
        body.extend_from_slice(&crc.to_le_bytes());
        body
    }

    pub(super) fn run(data: &[u8]) {
        let _ = fuzz_decode_entries(data);

        // Manifest body with a valid trailing CRC, so its parser is reached.
        let _ = decode_manifest(&crc_append(data.to_vec()));

        // End-to-end iterator: the file is `data` as the index block body plus its CRC.
        let index = crc_append(data.to_vec());
        let disk = SimDisk::new(2);
        disk.create("sst.1").expect("create sst");
        disk.write_at("sst.1", 0, &index).expect("write sst bytes");
        let meta = SstMeta {
            id: 1,
            min: Vec::new(),
            max: Vec::new(),
            index_off: 0,
            index_len: data.len() as u32,
        };
        let cache = std::cell::RefCell::new(Cache::new(1 << 20));
        if let Ok(mut it) = SstIter::new(&disk, &cache, &meta, &[]) {
            for _ in 0..64 {
                match it.next(&disk, &cache) {
                    Ok(Some(_)) => {}
                    _ => break,
                }
            }
        }
    }
}

mod store_wal {
    use tenon::store::fuzz::Wal;
    use tenon::store::{Disk, SimDisk};

    const NAME: &str = "wal.0";

    fn open(bytes: &[u8]) -> Option<(u64, usize)> {
        let disk = SimDisk::new(1);
        disk.create(NAME).expect("create wal");
        disk.write_at(NAME, 0, bytes).expect("write wal bytes");
        let (wal, batches) = Wal::open(&disk, NAME.into(), true).ok()?;
        assert_eq!(disk.size(NAME).unwrap(), wal.off);
        Some((wal.off, batches.len()))
    }

    pub(super) fn run(data: &[u8]) {
        // Completely arbitrary file contents.
        let _ = open(data);
        if data.is_empty() {
            return; // A zero-length frame is a seal, not a batch.
        }

        // WAL checksums include the filename. A malformed batch must fail decoding;
        // a successful open must replay the frame, not discard it as a torn tail.
        let mut framed = Vec::with_capacity(data.len() + 8);
        framed.extend_from_slice(&(data.len() as u32).to_le_bytes());
        let crc = crc32c::crc32c_append(crc32c::crc32c(NAME.as_bytes()), data);
        framed.extend_from_slice(&crc.to_le_bytes());
        framed.extend_from_slice(data);
        let Some(replayed) = open(&framed) else { return };
        assert_eq!(replayed, (framed.len() as u64, 1));

        // A partial third header must leave both complete batches intact.
        let mut two = framed.clone();
        two.extend_from_slice(&framed);
        let end = two.len() as u64;
        two.extend_from_slice(&framed[..7]);
        assert_eq!(open(&two), Some((end, 2)));
    }
}

// Fixed regressions remain useful independently of the original fuzz campaigns.
#[cfg(test)]
mod repros {
    use tenon::repl::coord::{ClusterState, Config, Coordinator, Msg as CMsg, NO_OWNER, Seq};
    use tenon::repl::group::{Acceptor, Entry, Group, Log, Machine, Msg as GMsg, Persist};
    use tenon::repl::register::{Acceptor as Register, Msg as RMsg};
    use tenon::repl::{Action, Rng};
    use tenon::store::fuzz::decode_manifest;
    use tenon::store::{Disk, Lsm, Options, SimDisk};

    #[derive(Default)]
    struct Kv;

    impl Machine for Kv {
        type Op = ();
        type Reply = ();
        fn eval(&self, _op: &(), _rev: u64) -> (Option<Vec<u8>>, ()) {
            (None, ())
        }
        fn apply(&mut self, _rev: u64, _data: &[u8]) {}
        fn reset(&mut self) {}
    }

    /// A member truncates the acceptor log below `acc.commit` with a higher-ballot `Accept` that
    /// carries no entries, then advances the learned watermark with a `Commit`. `Group::flush`
    /// then slices `log[emitted..commit]` with `emitted == commit > log.len`.
    #[test]
    fn group_flush_slices_past_truncated_log() {
        let mut g = Group::new(0, vec![0, 1, 2], Acceptor::default(), Kv, 0);
        let ents: Vec<Entry> = (1..=3).map(|rev| Entry { rev, data: None }).collect();
        g.handle(0, 0, GMsg::Accept { bal: 1, from: 0, ents, commit: 3, gc: 0 });
        // Higher ballot, from <= commit, no entries: Persist::Accept truncates the log to 0 while
        // acc.commit stays 3 (and emitted is already 3).
        g.handle(1, 0, GMsg::Accept { bal: 2, from: 0, ents: vec![], commit: 0, gc: 0 });
        // Watermark-only advance: `commit > emitted` is false but `wm > self.wm` is true, so flush
        // still slices the (now empty) log at [3..3].
        g.handle(2, 0, GMsg::Commit { bal: 2, commit: 0, wm: 1, gc: 0 });
    }

    /// Return the register value proposed when the peer's sequencer lease expires.
    fn takeover(version: u64, ep: u64) -> serde_json::Value {
        let cfg = Config {
            coords: vec![10, 11],
            nodes: vec![0, 1, 2],
            addrs: vec![],
            groups: 1,
            chunk: 8,
            seq_lease: 100,
            dead_timeout: 1 << 40,
            split: 0,
        };
        let registered = Register { voters: cfg.coords.clone(), ..Register::voter() };
        let mut c = Coordinator::new(10, cfg, Some(&registered), Rng(1));
        let st = ClusterState {
            version,
            nodes: (0..3).map(|n| (n, Default::default())).collect(),
            groups: vec![],
            topo: vec![],
            seq: Seq { ep, owner: NO_OWNER, res: 0 },
            cut: [0; 2],
        };
        let value = serde_json::to_vec(&st).unwrap();
        c.handle(0, 11, CMsg::State(st));
        let acts = c.tick(10_000_000);
        let bal = acts
            .iter()
            .find_map(|a| match a {
                Action::Send { msg: CMsg::Reg(RMsg::Prepare(b)), .. } => Some(*b),
                _ => None,
            })
            .expect("takeover must start register phase 1");
        let promise = CMsg::Reg(RMsg::Promise(bal, 0, (1, 0, 0), value));
        let mut out = c.handle(10_000_001, 11, promise.clone());
        out.extend(c.handle(10_000_001, 10, promise));
        let v = out
            .iter()
            .find_map(|a| match a {
                Action::Send { msg: CMsg::Reg(RMsg::Accept(b, v)), .. } if *b == bal => Some(v),
                _ => None,
            })
            .expect("phase 2 must start");
        serde_json::from_slice(v).unwrap()
    }

    #[test]
    fn coord_epoch_takeover_overflows() {
        assert_eq!(takeover(5, u64::MAX)["seq"]["ep"], u64::MAX);
    }

    #[test]
    fn coord_version_increment_overflows() {
        assert_eq!(takeover(u64::MAX, 0)["version"], u64::MAX);
    }

    /// Recovery leaves an uncommitted acceptor log (3 entries) with `commit = 0`. The leader (P1)
    /// records a `Promise` whose suffix starts at the log end (`k = 3`), then a first-ballot `Accept`
    /// from `k = 0` truncates the acceptor log to 0 (the leader survives: `prom == bal`). A second
    /// `Promise` completes quorum and `Group` slices `acc.log[..3]` on an empty log.
    #[test]
    fn group_promise_slices_shrunk_log() {
        // Recovered lbal >= the on_config ballot, so the leader's own Prepare is not answered
        // (otherwise the self-Promise forms the quorum before the log shrinks).
        let acc = Acceptor {
            lbal: 5,
            log: Log {
                v: (1..=3).map(|rev| Entry { rev, data: None }).collect(),
                ..Default::default()
            },
            ..Default::default()
        };
        let mut g = Group::new(0, vec![0, 1, 2], acc, Kv, 0);
        g.on_config(0, 0, 1);
        let one = |rev| Entry { rev, data: None };
        g.handle(
            1,
            1,
            GMsg::Promise {
                bal: 1,
                lbal: 0,
                from: 3,
                log: vec![one(1)],
                commit: 0,
                w: false,
                len: 4,
                cut: false,
            },
        );
        // First accepted Accept at this ballot: truncates the (uncommitted) log to 0.
        g.handle(2, 0, GMsg::Accept { bal: 1, from: 0, ents: vec![], commit: 0, gc: 0 });
        // Second Promise completes the phase-1 quorum and slices acc.log[..3].
        g.handle(
            3,
            2,
            GMsg::Promise {
                bal: 1,
                lbal: 0,
                from: 0,
                log: vec![one(1)],
                commit: 0,
                w: false,
                len: 1,
                cut: false,
            },
        );
    }

    /// A snapshot install at `usize::MAX` (peer-supplied snapshot index, or a corrupt stored meta)
    /// sets `commit = emitted = usize::MAX` and `log.gc = usize::MAX`. A later `Accept` with
    /// `from = usize::MAX` passes the `from <= commit` guard; `Acceptor::apply` then overflows at
    /// `from + i` and `from + ents.len`, and `Log::len` (`gc + v.len`) wraps in release,
    /// leaving `commit > log.len`. The message must be dropped instead.
    #[test]
    fn group_accept_from_max_after_snapshot_install_rejected() {
        let mut g = Group::new(0, vec![0, 1, 2], Acceptor::default(), Kv, 0);
        // `Group::install` persists `Install(idx)`, which sets `commit = max(commit, idx)` and
        // trims the log (a no-op here).
        g.install(0, usize::MAX, 1, 0);
        let e = |rev| Entry { rev, data: None };
        let acts = g.handle(
            0,
            0,
            GMsg::Accept { bal: 1, from: usize::MAX, ents: vec![e(1), e(2)], commit: 0, gc: 0 },
        );
        assert!(
            !acts.iter().any(|a| matches!(a, Action::Persist(Persist::Accept { .. }))),
            "an Accept whose slots overflow usize must not be persisted"
        );
        assert!(g.acc.log.v.is_empty(), "the overflowing Accept must not append");
        assert!(
            g.acc.commit <= g.acc.log.len(),
            "commit {} must not exceed log length {}",
            g.acc.commit,
            g.acc.log.len()
        );
    }

    /// A manifest entry with `id = u64::MAX - 1` (corrupt/damaged or crafted local disk; the
    /// manifest has a CRC but no semantic check) has no headroom to allocate further WAL/SST ids.
    /// `Lsm::open` rejects it with `InvalidData` instead of later overflowing, wrapping, and
    /// reusing SST id 0. Local-disk-only: not reachable from a client or peer.
    #[test]
    fn store_lsm_next_sst_id_overflows() {
        use tenon::store::{Disk, Lsm, Options, SimDisk};
        fn cat(_k: &[u8], b: Option<&[u8]>, ops: &[&[u8]]) -> Vec<u8> {
            let mut v = b.map(|b| b.to_vec()).unwrap_or_default();
            for op in ops {
                v.extend_from_slice(op);
            }
            v
        }
        fn keep(_k: &[u8], _v: &[u8], _h: u64) -> bool {
            true
        }
        let id = u64::MAX - 1;
        // MANIFEST: "TNM3", oldest live WAL, clock, no runs, (level, id, index off/len, min/max), CRC32C.
        let mut m = b"TNM3".to_vec();
        m.extend_from_slice(&0u64.to_le_bytes());
        m.extend_from_slice(&0u64.to_le_bytes());
        m.push(0);
        m.push(0);
        m.extend_from_slice(&id.to_le_bytes());
        m.extend_from_slice(&0u64.to_le_bytes());
        m.extend_from_slice(&0u32.to_le_bytes());
        m.extend_from_slice(&0u32.to_le_bytes());
        m.extend_from_slice(&0u32.to_le_bytes());
        let crc = crc32c::crc32c(&m);
        m.extend_from_slice(&crc.to_le_bytes());
        let disk = SimDisk::new(3);
        disk.create("MANIFEST").unwrap();
        disk.write_at("MANIFEST", 0, &m).unwrap();
        let mut o = Options::new(cat, keep);
        o.memtable_bytes = 1; // one flush per write, so `new_id` runs repeatedly
        o.sst_bytes = 256;
        o.block_bytes = 64;
        o.cache_bytes = 1 << 12;
        o.l0_files = 1;
        let err = Lsm::open(Box::new(disk), o).err().expect("absurd manifest id must be rejected");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    /// Honest schedule: X learned commit 3 at bal 1; the bal-2 leader
    /// (whose promise quorum reported commit 1) sends a chunked first Accept {from 1, [e2]}, then a
    /// Commit advancing wm. X must keep `commit <= len` and not panic.
    #[test]
    fn honest_chunked_accept_truncates_below_commit() {
        let mut x = Group::new(2, vec![0, 1, 2], Acceptor::default(), Kv, 0);
        let ents: Vec<Entry> =
            (1..=3).map(|rev| Entry { rev, data: Some(vec![rev as u8].into()) }).collect();
        let acc = |bal, from, ents, commit| GMsg::Accept { bal, from, ents, commit, gc: 0 };
        x.handle(0, 0, acc(1, 0, ents.clone(), 0));
        x.handle(1, 0, GMsg::Commit { bal: 1, commit: 3, wm: 0, gc: 0 });
        assert_eq!(x.emitted(), 3);
        x.handle(2, 1, acc(2, 1, vec![ents[1].clone()], 1));
        assert!(x.acc.commit <= x.acc.log.len());
        assert_eq!(x.acc.log.v, ents);
        x.handle(3, 1, GMsg::Commit { bal: 2, commit: 1, wm: 5, gc: 0 });
    }

    /// A crafted MANIFEST carried ids near `u64::MAX`, so `Lsm::start_compact`'s `id + 4 * files`
    /// would overflow (panic with overflow checks, wrong stale decision in release). `Lsm::open` now
    /// rejects manifest ids without headroom; the crafted store must fail to open, not panic.
    #[test]
    fn store_lsm_stale_id_add_overflows() {
        const DATA: [u8; 33] = [
            254, 255, 255, 255, 255, 255, 255, 255, 126, 126, 255, 255, 255, 255, 218, 64, 61, 210,
            42, 61, 255, 255, 10, 255, 1, 0, 0, 0, 0, 0, 0, 0, 255,
        ];
        let data = &DATA[..];
        let num = |at: usize| {
            let mut b = [0u8; 8];
            for (i, x) in data.iter().skip(at).take(8).enumerate() {
                b[i] = *x;
            }
            u64::from_le_bytes(b)
        };
        let cat = |_k: &[u8], base: Option<&[u8]>, ops: &[&[u8]]| {
            let mut v = base.map(|b| b.to_vec()).unwrap_or_default();
            for op in ops {
                v.extend_from_slice(op);
            }
            v
        };
        let keep = |_k: &[u8], _v: &[u8], _h: u64| true;
        let mut o = Options::new(cat, keep);
        o.memtable_bytes = 1024;
        o.sst_bytes = 1024;
        o.block_bytes = 64;
        o.cache_bytes = 1 << 12;
        o.l0_files = 1;

        let mut ids = vec![num(0)];
        let mut manifest = b"TNM3".to_vec();
        manifest.extend_from_slice(&0u64.to_le_bytes()); // oldest live WAL
        manifest.extend_from_slice(&0u64.to_le_bytes()); // clock
        manifest.push(0); // no runs below L0
        let n = 1 + data.get(32).copied().unwrap_or(0) as usize % 4;
        for i in 0..n {
            let level = 0;
            let id = match i {
                0 => ids[0],
                _ => num(40 + i * 8),
            };
            if i > 0 {
                ids.push(id);
            }
            // level, id, index offset/length, min/max key
            manifest.push(level);
            manifest.extend_from_slice(&id.to_le_bytes());
            manifest.extend_from_slice(&num(8 + i * 8).to_le_bytes());
            manifest.extend_from_slice(&(num(16 + i * 8) as u32).to_le_bytes());
            let (min, max) = (&data[..data.len().min(4)], &data[..data.len().min(8)]);
            manifest.extend_from_slice(&(min.len() as u32).to_le_bytes());
            manifest.extend_from_slice(min);
            manifest.extend_from_slice(&(max.len() as u32).to_le_bytes());
            manifest.extend_from_slice(max);
        }
        let crc = crc32c::crc32c(&manifest);
        manifest.extend_from_slice(&crc.to_le_bytes());
        assert!(decode_manifest(&manifest).is_some(), "manifest must decode");
        assert!(ids.iter().any(|&id| id > u64::MAX / 8), "artifact needs a huge file id");

        let disk = SimDisk::new(3);
        disk.create("MANIFEST").unwrap();
        disk.write_at("MANIFEST", 0, &manifest).unwrap();
        assert!(
            Lsm::open(Box::new(disk), o).is_err(),
            "manifest ids without headroom must be rejected"
        );
    }

    /// A forged `Accept` with `gc = usize::MAX` installs a position at `usize::MAX` (the snapshot-gap
    /// rule persists `Install(gc)`), so the leader log starts at `usize::MAX`. A later grant appends
    /// a slot and `Log::len` (`gc + v.len`) wraps: overflow panic.
    #[test]
    fn group_gc_max_does_not_overflow_log_len() {
        let mut g = Group::new(0, vec![0], Acceptor::default(), Kv, 0);
        g.max_lag = Some(0);
        g.dapplied = usize::MAX;
        g.handle(0, 0, GMsg::Accept { bal: 1, from: 1, ents: vec![], commit: 0, gc: usize::MAX });
        // The host answers the snapshot request at the same bogus index.
        g.install(0, usize::MAX, 0, usize::MAX);
        let seq = |acts: Vec<Action<GMsg, Persist, tenon::repl::group::Out<()>>>| {
            acts.into_iter().find_map(|a| match a {
                Action::Done { result: tenon::repl::group::Out::Seq(r), .. } => Some(r),
                _ => None,
            })
        };
        let Some(tenon::repl::group::SeqReq::Epoch { bal, req }) = seq(g.on_config(0, 0, 2)) else {
            panic!("phase 1 must complete");
        };
        g.on_epoch(0, bal, req, 1);
        let Some(tenon::repl::group::SeqReq::Next { bal, req, n }) = seq(g.submit(0, 1, ())) else {
            panic!("leader must request revisions");
        };
        g.tick(10_000_000);
        assert_eq!(g.acc.log.gc, usize::MAX);
        g.on_grant(10_000_000, bal, req, 1, 5, n);
        assert_eq!(g.emitted(), usize::MAX);
        // The grant appends a slot at index usize::MAX (release tests do not enable overflow checks).
        let log = Log { gc: usize::MAX, rev: 0, v: vec![Entry { rev: 1, data: None }].into() };
        assert_eq!(log.len(), usize::MAX, "log length must saturate");
    }
}
