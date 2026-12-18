//! Replay with STRIPE_SEED=3 cargo test stripe::dst -- --nocapture.
//! Real controller script and shard copier; substitute the API and NVMe peers.
use super::*;
use mlua::{Lua, LuaSerdeExt};
use std::collections::{BTreeMap, BTreeSet, HashSet};

const CHUNKS: usize = 41;

fn allocation_mask(ranges: &str, count: usize) -> Result<Vec<u64>, String> {
    let map = format!(
        "blip-map 1\nblock 128\nbase full\n{}\nend\n",
        ranges.trim_end()
    );
    read_allocated(map.as_bytes(), "seed", count)
}

fn read_chunk(raw: &File, map: &[u64], chunk: usize) -> Result<Staged, String> {
    stage_chunk(raw, map, chunk, None).map_err(io)
}

impl Parent {
    fn unchanged(&self, seed: &File, id: u32, xml: &str, job: &Job) -> Reuse {
        self.compare(
            seed,
            shared_chunks(xml, self.dev.id, id, self.have.len(), || None),
            job,
        )
    }
}

impl Copy {
    fn peers_mut(&mut self) -> &mut [Option<Peer>] {
        let CopySource::Ring(peers) = &mut self.source else {
            panic!("expected ring copy")
        };
        peers
    }

    fn raw_chunk(&self, i: usize) -> Result<Staged, String> {
        let CopySource::Ring(peers) = &self.source else {
            panic!("expected ring copy")
        };
        mirror_chunk(peers, i)
    }

    fn reuse(&mut self, p: Parent, map: Vec<u64>) {
        let CopySource::Seed { parent, .. } = &mut self.source else {
            panic!("expected seed copy")
        };
        *parent = Some(Box::new((p, map)));
    }
}

impl Readers {
    pub(super) fn channel(self: &Arc<Self>) -> (Peer, mpsc::Receiver<(usize, Reply)>) {
        let (send, requests) = mpsc::sync_channel(COPY_WORKERS);
        let peer = self.peer(Arc::new(()), move |i, reply| send.send((i, reply)).unwrap());
        (peer, requests)
    }
}

#[test]
fn interrupted_sparse_repair_cannot_publish_a_failed_wipe() {
    let dir = tempfile::tempdir().unwrap();
    let thin = Thin::open(dir.path().into()).unwrap();
    let disk = dir.path().join("raw");
    let raw = File::create(&disk).unwrap();
    raw.set_len(2 * CHUNK).unwrap();
    let tail = 2 * CHUNK - BLOCK_BYTES as u64;
    raw.write_all_at(&[9], 0).unwrap();
    raw.write_all_at(&[8], tail).unwrap();
    let open = || Cache::open(&thin, "shard", disk.to_str().unwrap(), 2).unwrap();
    assert!(Cache::check_live(&thin, "shard", 2).is_err());
    fs::write(dir.path().join("shard.ready"), []).unwrap();
    assert!(Cache::check_live(&thin, "shard", 2).is_err());
    open().publish(&[0]).unwrap();
    Cache::check_live(&thin, "shard", 2).unwrap();
    let allocated = allocation_mask("c 0 1\nc 127 1", 2).unwrap();
    let mut dst = open();
    dst.raw = File::open(&disk).unwrap(); // read-only: the wipe must fail
    assert!(dst.clear_unmarked(&allocated).is_err());
    let dst = open();
    assert_eq!(dst.have, [1, 0]);
    dst.clear_unmarked(&allocated).unwrap();
    // The replacement peer has a hole covering the entire second chunk.
    dst.publish(&[1]).unwrap();
    assert_eq!(open().have, [1, 1]);
    let raw = File::open(disk).unwrap();
    let mut byte = [0];
    raw.read_exact_at(&mut byte, 0).unwrap();
    assert_eq!(byte, [9]);
    raw.read_exact_at(&mut byte, tail).unwrap();
    assert_eq!(byte, [0]);
}

#[test]
fn failed_flush_cannot_publish_or_recover_a_slot() {
    let dir = tempfile::tempdir().unwrap();
    let name = dir.path().join("shard");
    let name = name.to_str().unwrap();
    fs::write(format!("{name}.ready"), [1, 0]).unwrap();
    // Absolute name keeps the marks readable while procfs rejects fsync.
    let thin = Thin::open("/proc".into()).unwrap();
    assert!(Cache::open(&thin, name, "/dev/null", 2).is_err());
    let thin = Thin::open(dir.path().into()).unwrap();
    let cache = Cache::open(&thin, "shard", "/dev/null", 2).unwrap();
    assert!(cache.publish(&[1]).is_err()); // /dev/null rejects fdatasync
    assert_eq!(cache.have, [1, 0]);
    assert_eq!(fs::read(format!("{name}.ready")).unwrap(), [1, 0]);
}

#[test]
fn fork_recovery_seals_visible_marks_before_owner_ack() {
    let dir = tempfile::tempdir().unwrap();
    let thin = Thin::open(dir.path().into()).unwrap();
    let name = "snapshot-child-shard";
    let new = format!("{name}.new");
    let marks = dir.path().join(format!("{name}.ready"));
    let disk = dir.path().join("raw");
    fs::write(&disk, [7]).unwrap();
    fs::write(dir.path().join(&new), "p 2 1 - - ").unwrap();
    // A failed fork can leave a prefix of the inherited marks alongside
    // .new. Only the final device record makes the marks eligible for use.
    fs::write(&marks, [1]).unwrap();
    assert!(thin.checked(name).unwrap().is_none());
    fs::write(&marks, [1, 0, 0]).unwrap();
    thin.rename(&new, name).unwrap();
    let open = || Cache::open(&thin, name, disk.to_str().unwrap(), 3).unwrap();
    let mut worker = open();
    worker.raw.write_all_at(&[9], CHUNK).unwrap();
    // /dev/null accepts the mark write but rejects its fdatasync.
    worker.marks = File::create("/dev/null").unwrap();
    assert!(worker.publish(&[1]).is_err());
    assert!(!complete(&worker.have, 1, 3));
    drop(worker);

    // Model a reopened fd seeing clean page-cache bytes after EIO. Separate
    // the visible image from the stable image so a bare sync cannot fix it.
    fs::write(&marks, [1, 1, 0]).unwrap();
    let recovered = open();
    assert!(complete(&recovered.have, 1, 3));
    fs::write(&marks, [1, 0, 0]).unwrap();
    recovered.marks.sync_data().unwrap();
    assert!(!complete(&open().have, 1, 3));
    recovered.seal().unwrap();
    drop(recovered);
    let restarted = open();
    assert!(complete(&restarted.have, 1, 3));
    assert!(!complete(&restarted.have, 2, 3));
    let mut byte = [0];
    File::open(disk)
        .unwrap()
        .read_exact_at(&mut byte, CHUNK)
        .unwrap();
    assert_eq!(byte, [9]);
}

fn single_block(byte: u8) -> Staged {
    let file = tempfile::tempfile().unwrap();
    file.set_len(BLOCK_BYTES as u64).unwrap();
    file.write_all_at(&[byte], 0).unwrap();
    read_chunk(&file, &[1], 0).unwrap()
}

#[test]
fn interrupted_and_short_splices() {
    use rustix::io::Errno;
    use std::io::ErrorKind;
    let mut reads = [Err(Errno::INTR), Ok(5), Ok(2)].into_iter();
    let mut writes = [Ok(2), Err(Errno::INTR), Ok(3), Ok(2)].into_iter();
    let mut trace = Vec::new();
    pump(
        7,
        |_| reads.next().unwrap(),
        |n| {
            trace.push(n);
            writes.next().unwrap()
        },
    )
    .unwrap();
    assert_eq!(trace, [5, 3, 3, 2]);
    assert_eq!(
        pump(1, |_| Ok(2), Ok).unwrap_err().kind(),
        ErrorKind::InvalidData
    );
    assert_eq!(
        pump(1, Ok, |_| Ok(2)).unwrap_err().kind(),
        ErrorKind::InvalidData
    );
    let mut writes = [Ok(2), Err(Errno::INTR), Err(Errno::IO)].into_iter();
    let err = pump(5, Ok, |_| writes.next().unwrap()).unwrap_err();
    assert_eq!(err.raw_os_error(), Some(Errno::IO.raw_os_error()));
    assert_eq!(
        pump(1, Ok, |_| Ok(0)).unwrap_err().kind(),
        ErrorKind::WriteZero
    );
    let short = tempfile::tempfile().unwrap();
    short.set_len(BLOCK_BYTES as u64 - 1).unwrap();
    let dst = tempfile::tempfile().unwrap();
    assert_eq!(
        splice_runs(&short, 0, &dst, 0, 1, None).unwrap_err().kind(),
        ErrorKind::UnexpectedEof
    );
}

#[test]
fn fragmented_namespace_map_must_be_complete_before_use() {
    use std::fmt::Write;
    let file = tempfile::NamedTempFile::new().unwrap();
    let path = file.path().to_str().unwrap();
    let header = "blip-map 1\nblock 128\nbase full\n";
    let mut text = header.to_string();
    for block in (0..65536).step_by(2) {
        writeln!(text, "c {block} 1").unwrap();
    }
    fs::write(path, &text).unwrap();
    assert!(allocated(path, 1024).is_err());
    text.push_str("end\n");
    let mut bytes = text.into_bytes();
    bytes.resize(bytes.len().next_multiple_of(4096), 0);
    fs::write(path, &bytes).unwrap();
    assert_eq!(
        allocated(path, 1024).unwrap(),
        vec![0x5555555555555555; 1024]
    );
    for invalid in [
        "c 0 0\n",
        "c 0 1 extra\n",
        "c 63 2\n",
        "c 0 2\nc 1 1\n",
        "c 3 1\nc 0 1\n",
        "z 0 1\n",
        "end\n\0c 0 1\n",
    ] {
        fs::write(path, format!("{header}{invalid}end\n")).unwrap();
        assert!(allocated(path, 1).is_err(), "{invalid:?}");
    }
    fs::write(path, "blip-map 1\nblock 128\nbase prior\nc 0 1\nend\n").unwrap();
    assert!(allocated(path, 1).is_err());
    // A lost delimiter must not make the reader allocate the namespace size.
    fs::write(path, header).unwrap();
    file.as_file().set_len(2 << 30).unwrap();
    assert!(allocated(path, 1).is_err());
}

#[test]
fn sparse_direct_splice_preserves_offsets_and_holes() {
    use std::os::unix::fs::OpenOptionsExt;
    let src = tempfile::NamedTempFile::new().unwrap();
    let b = BLOCK_BYTES as u64;
    src.as_file().set_len(2 * CHUNK).unwrap();
    for (at, byte) in [(0, 1), (b, 2), (2 * b, 3), (CHUNK - 1, 4)] {
        src.as_file().write_all_at(&[byte], CHUNK + at).unwrap();
    }
    let input = match File::options()
        .read(true)
        .custom_flags(rustix::fs::OFlags::DIRECT.bits() as i32)
        .open(src.path())
    {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => src.reopen().unwrap(),
        Err(e) => panic!("{e}"),
    };
    let map = allocation_mask("c 64 2\nc 127 1\n", 2).unwrap();
    let dst = tempfile::tempfile().unwrap();
    dst.write_all_at(&[9], 2 * CHUNK + 2 * b).unwrap();
    read_chunk(&input, &map, 1).unwrap().put(&dst, 2).unwrap();
    for (at, want) in [(0, 1), (b, 2), (2 * b, 9), (CHUNK - 1, 4)] {
        let mut byte = [0];
        dst.read_exact_at(&mut byte, 2 * CHUNK + at).unwrap();
        assert_eq!(byte, [want]);
    }
    read_chunk(&input, &map, 0).unwrap().put(&dst, 3).unwrap();
    assert_eq!(dst.metadata().unwrap().len(), 3 * CHUNK);
}

#[test]
fn dense_splice_requires_the_whole_chunk_at_offset() {
    let src = tempfile::tempfile().unwrap();
    let dst = tempfile::tempfile().unwrap();
    let data: Vec<_> = (0..CHUNK).map(|i| (i % 251) as u8).collect();
    src.write_all_at(&data, CHUNK).unwrap();
    dst.write_all_at(&[9], CHUNK - 1).unwrap();
    dst.write_all_at(&[8], 2 * CHUNK).unwrap();
    splice_runs(&src, CHUNK, &dst, CHUNK, u64::MAX, None).unwrap();
    let mut got = vec![0; data.len() + 2];
    dst.read_exact_at(&mut got, CHUNK - 1).unwrap();
    assert_eq!(got[0], 9);
    assert_eq!(&got[1..=data.len()], data);
    assert_eq!(got[data.len() + 1], 8);
    src.set_len(2 * CHUNK - 1).unwrap();
    assert_eq!(
        splice_runs(&src, CHUNK, &dst, CHUNK, u64::MAX, None)
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::UnexpectedEof
    );
}

#[test]
fn late_reply_cannot_overwrite_mirror() {
    const WATCHDOG: Duration = Duration::from_secs(5);
    let mirror = single_block(7);
    let readers = Readers::new();
    let (slow, pending) = readers.channel();
    let (fast, requests) = readers.channel();
    let (done, result) = mpsc::channel();
    thread::spawn(move || {
        // Only the unanswered primary should time out. Bound a stalled
        // failover without racing mirror staging against that deadline.
        let sources = [(&slow, Duration::ZERO), (&fast, WATCHDOG)];
        let _ = done.send(fetch_blocks(0, sources, u64::MAX));
    });
    let (_, reply) = requests.recv_timeout(WATCHDOG).expect("no mirror request");
    let (_, late) = pending.recv_timeout(WATCHDOG).expect("primary was skipped");
    assert!(late.expired());
    reply.send(Ok(mirror)).unwrap();
    let dst = tempfile::tempfile().unwrap();
    result
        .recv_timeout(WATCHDOG)
        .expect("fetch stalled after mirror reply")
        .unwrap()
        .put(&dst, 0)
        .unwrap();
    let empty = tempfile::tempfile().unwrap();
    assert_eq!(
        splice_runs(&empty, 0, &dst, 0, 1, Some(&late))
            .unwrap_err()
            .raw_os_error(),
        Some(rustix::io::Errno::CANCELED.raw_os_error())
    );
    assert!(late.send(Ok(single_block(8))).is_err());
    let mut byte = [0];
    dst.read_exact_at(&mut byte, 0).unwrap();
    assert_eq!(byte, [7]);
}

#[test]
fn stalled_peer_cannot_consume_the_mirrors_workers_or_grow_unbounded() {
    const WATCHDOG: Duration = Duration::from_secs(5);
    let readers = Readers::new();
    let (blocked, started) = mpsc::channel();
    let (release, wait) = mpsc::channel();
    let (finished, done) = mpsc::channel();
    let owner = Arc::new(());
    let current = Arc::downgrade(&owner);
    let slow = readers.peer(owner, move |i, reply| {
        if i == 0 {
            blocked.send(()).unwrap();
            wait.recv_timeout(WATCHDOG).unwrap();
            finished
                .send(reply.expired() && current.upgrade().is_none())
                .unwrap();
        }
    });
    let fast = readers.peer(Arc::new(()), |_, reply| {
        reply.send(Ok(single_block(9))).unwrap()
    });
    let waiting = Arc::new(());
    let request = |i| {
        slow.request(
            i,
            Reply {
                wanted: 1,
                tx: mpsc::channel().0,
                waiting: Arc::downgrade(&waiting),
            },
        )
    };
    request(0).unwrap();
    started.recv_timeout(WATCHDOG).unwrap();
    for i in 1..=COPY_WORKERS {
        request(i).unwrap();
    }
    assert!(request(COPY_WORKERS + 1).is_err());
    assert_eq!(readers.count(), 1);
    // Submission to a full primary must immediately use the second peer.
    let data = fetch_blocks(0, [(&slow, WATCHDOG), (&fast, WATCHDOG)], 1).unwrap();
    let mut byte = [0];
    data.file.read_exact_at(&mut byte, 0).unwrap();
    assert_eq!(byte, [9]);
    assert_eq!(readers.count(), 2);
    drop(waiting);
    drop((slow, fast, readers));
    release.send(()).unwrap();
    assert!(done.recv_timeout(WATCHDOG).unwrap());
}

#[test]
fn placement_never_follows_a_reused_volume_name() {
    let mut sim = Sim::new();
    let uid = "compute.tenon.io/volume-uid";
    sim.snapshot["metadata"] = json!({"namespace":"ns","annotations":{(uid):"old"}});
    sim.snapshot["spec"]["volume"] = "root".into();
    for host in ["a", "b", "c"] {
        sim.join(host, 100);
    }
    sim.volume("replacement", "b");
    sim.tick("Pending");
    assert!(sim.snapshot["status"]["striping"]["source"].is_null());
    assert!(sim.snapshot["status"]["volumeSource"].is_null());

    // An unannotated manual save binds on the first read, before placement.
    sim.snapshot["metadata"] = json!({"namespace":"ns"});
    sim.hosts.remove("c");
    sim.volume("old", "a");
    sim.tick("Pending");
    assert_eq!(sim.snapshot["metadata"]["annotations"][uid], "old");
    sim.volume("replacement", "b");
    sim.join("c", 100);
    sim.tick("Distributing");
    assert_eq!(sim.snapshot["status"]["striping"]["source"], "a");
    assert_eq!(
        sim.snapshot["status"]["volumeSource"],
        json!({"node":"a","uid":"old"})
    );
}

struct Sim {
    lua: Lua,
    snapshot: Value,
    hosts: BTreeMap<String, Value>,
    pools: BTreeMap<String, Vec<Value>>,
    dir: tempfile::TempDir,
    full_chunks: bool,
    chunks: usize,
}

impl Sim {
    fn new() -> Self {
        let lua = Lua::new();
        lua.set_memory_limit(256 << 20).unwrap(); // Mortise --script-memory
        lua.load(
            r#"
            function get(w,k)
              if w=='hosts' then return hosts[k] end
              if w=='volumes' then return volume end
              assert(w=='snapshots'); if k=='ns/base' then return base end
              return input
            end
            function key(h) return h.metadata.name end
            function list(w,index,node)
              if w=='hosts' and index=='all' then
                local all = {}
                for _,h in pairs(hosts) do all[#all+1] = h end
                return all
              end
              assert(w=='pools' and index=='node'); return pools[node] or {}
            end
            function reads(...)
              local out = {}
              for i,r in ipairs({...}) do
                if r[1]=='get' then out[i] = get(table.unpack(r,2))
                elseif r[1]=='list' then out[i] = list(table.unpack(r,2))
                else
                  assert(r[1]=='peek' and r[2]=='list')
                  out[i] = list(table.unpack(r,3))
                end
              end
              return table.unpack(out,1,select('#',...))
            end
            function queue() end
            function resync() synced=true end
            function patch(w,k,p)
              local function merge(a,b)
                for k,v in pairs(b) do
                  if type(v)=='table' and k~='slots' then
                    a[k]=a[k] or {}; merge(a[k],v)
                  else a[k]=v end
                end
              end
              merge(snapshot,p)
            end
        "#,
        )
        .exec()
        .unwrap();
        lua.load(include_str!("../../controllers/lib/stripes.lua"))
            .exec()
            .unwrap();
        lua.load(include_str!("../../controllers/stripes.lua"))
            .exec()
            .unwrap();
        lua.load("changed('pools',{}); assert(synced)")
            .exec()
            .unwrap();
        Self {
            lua,
            snapshot: json!({"metadata":{}, "spec":{"striping":{}}, "status":{"hosts":{}}}),
            hosts: BTreeMap::new(),
            pools: BTreeMap::new(),
            dir: tempfile::tempdir().unwrap(),
            full_chunks: false,
            chunks: CHUNKS,
        }
    }

    fn volume(&self, uid: &str, node: &str) {
        let v = json!({"metadata":{"uid":uid,"labels":{(crate::NODE):node}}});
        self.lua
            .globals()
            .set("volume", self.lua.to_value(&v).unwrap())
            .unwrap();
    }

    fn join(&mut self, name: &str, free: usize) {
        self.hosts.insert(
            name.into(),
            json!({"metadata":{"name":name},
            "status":{"ready":true,"storage":{"striping":true}}}),
        );
        self.pools.insert(
            name.into(),
            vec![json!({"metadata":{"uid":name},
            "status":{"phase":"Ready","freeMiB":free}})],
        );
        File::create(self.dir.path().join(name))
            .unwrap()
            .set_len(self.chunks as u64 * CHUNK)
            .unwrap();
    }

    fn cache(&self, node: &str) -> Cache {
        let thin = Thin::open(self.dir.path().into()).unwrap();
        Cache::open(
            &thin,
            node,
            thin.dir.join(node).to_str().unwrap(),
            self.chunks,
        )
        .unwrap()
    }

    fn slots(&self) -> Vec<Slot> {
        Vec::deserialize(&self.snapshot["status"]["striping"]["slots"]).unwrap()
    }

    fn tick(&mut self, phase: &str) {
        let l = &self.lua;
        let g = l.globals();
        g.set("input", l.to_value(&self.snapshot).unwrap()).unwrap();
        g.set("snapshot", l.to_value(&self.snapshot).unwrap())
            .unwrap();
        g.set("hosts", l.to_value(&self.hosts).unwrap()).unwrap();
        g.set("pools", l.to_value(&self.pools).unwrap()).unwrap();
        // Mortise renews its one-second deadline on each resume. Our reads
        // don't yield, so apply the same hook to the entire reconcile.
        let start = std::time::Instant::now();
        l.set_hook(
            mlua::HookTriggers::new().every_nth_instruction(10_000),
            move |_, _| {
                if start.elapsed() > Duration::from_secs(1) {
                    return Err(mlua::Error::runtime(
                        "stripe reconcile exceeded script timeout",
                    ));
                }
                Ok(mlua::VmState::Continue)
            },
        )
        .unwrap();
        l.load("reconcile('ns/s')").exec().unwrap();
        l.remove_hook();
        self.snapshot = l.from_value(g.get("snapshot").unwrap()).unwrap();
        let st = &self.snapshot["status"];
        assert_eq!(st["striping"]["phase"], phase, "{st}");
        if phase == "Pending" {
            return;
        }

        // Oracle: walk the ring in pairs. Check marks and bytes on two distinct
        // live disks, independently of owners(), complete() and status claims.
        let slots = self.slots();
        let mut seen = BTreeSet::new();
        for slot in &slots {
            let n = &slot.node;
            assert!(seen.insert(n));
            assert_eq!(
                self.snapshot["metadata"]["labels"][format!("hosts.compute.tenon.io/{n}")],
                "true"
            );
            if phase == "Ready" {
                assert_eq!(self.hosts[n]["status"]["ready"], true);
                assert_eq!(self.pools[n][0]["status"]["phase"], "Ready");
                assert!(slot.stored(&st["hosts"][n]));
            }
        }
        if phase != "Ready" {
            return;
        }
        let disks: Vec<_> = slots
            .iter()
            .map(|slot| {
                let node = &slot.node;
                let disk = File::open(self.dir.path().join(node)).unwrap();
                // Read directly; Cache::open could create a missing completion file.
                let marks = fs::read(self.dir.path().join(format!("{node}.ready"))).unwrap();
                assert_eq!(marks.len(), self.chunks);
                (node, disk, marks)
            })
            .collect();
        let mut ring = disks.iter().cycle();
        let mut left = ring.next().unwrap();
        for chunk in 0..self.chunks {
            let right = ring.next().unwrap();
            for (node, disk, marks) in [left, right] {
                assert_eq!(marks[chunk], 1, "{node}: uncommitted chunk {chunk}");
                let mut b = [0];
                disk.read_exact_at(&mut b, chunk as u64 * CHUNK).unwrap();
                assert_eq!(b[0], chunk as u8 + 1, "{node}: wrong chunk {chunk}");
            }
            left = right;
        }
    }

    fn worker(
        &self,
        node: &str,
        slot: Option<usize>,
        interrupt: bool,
        source: Option<&File>,
    ) -> Copy {
        let slots = self.slots();
        let st = &self.snapshot["status"];
        let seed = st["striping"]["phase"] == "Distributing";
        let full = self.full_chunks;
        let chunks = self.chunks;
        let readers = Readers::new();
        let peer = |file: Option<File>| {
            let map = vec![if full { u64::MAX } else { 1 }; chunks];
            readers.peer(Arc::new(()), move |chunk, reply| {
                let result = if interrupt && chunk >= chunks - 6 {
                    Err("interrupted".into())
                } else if let Some(f) = &file {
                    stage_chunk(f, &map, chunk, Some(&reply)).map_err(io)
                } else {
                    Ok(single_block(chunk as u8 + 1))
                };
                reply.send(result).unwrap();
            })
        };
        let source = if seed && full && st["origin"] == node {
            CopySource::Local(source.unwrap().try_clone().unwrap(), vec![u64::MAX; chunks])
        } else if seed {
            CopySource::Seed {
                peer: peer(source.map(|f| f.try_clone().unwrap())),
                parent: None,
            }
        } else {
            CopySource::Ring(
                slots
                    .iter()
                    .enumerate()
                    .map(|(i, p)| {
                        if supplies(i, slot, slots.len())
                            && p.node != node
                            && p.stored(&st["hosts"][&p.node])
                        {
                            Some(peer(Some(
                                File::open(self.dir.path().join(&p.node)).unwrap(),
                            )))
                        } else {
                            None
                        }
                    })
                    .collect(),
            )
        };
        Copy {
            slot,
            width: slots.len(),
            source,
        }
    }

    fn copy(&mut self, i: usize, interrupt: bool) {
        self.copy_from(i, interrupt, None);
    }

    fn copy_from(&mut self, i: usize, interrupt: bool, source: Option<&File>) {
        let slots = self.slots();
        let node = &slots[i].node;
        let result = self
            .worker(node, Some(i), interrupt, source)
            .run(self.cache(node), &Job::default());
        assert_eq!(result.is_err(), interrupt, "{result:?}");
        let reopened = self.cache(node);
        let done = complete(&reopened.have, i, slots.len());
        assert_eq!(done, !interrupt);
        assert!(reopened.have.contains(&1));
        let mut report = json!({"shardPool":node,"phase":"Copying"});
        if done {
            reopened.seal().unwrap();
            report["shard"] = slots[i].generation.into();
            report["phase"] = "Stored".into();
        }
        self.snapshot["status"]["hosts"][node] = report;
    }
}

#[test]
fn failed_receipt_flush_keeps_the_seed_until_restart_finishes_distribution() {
    let mut s = Sim::new();
    s.snapshot["metadata"]["namespace"] = "ns".into();
    s.snapshot["spec"]["volume"] = "root".into();
    s.volume("disk", "a");
    for n in ["a", "b", "c"] {
        s.join(n, 10);
    }
    s.tick("Distributing");
    s.snapshot["status"]["origin"] = "a".into();
    let slot = s.slots().iter().position(|p| p.node == "b").unwrap();
    for i in 0..3 {
        s.copy(i, i == slot);
    }
    s.tick("Distributing");
    let mut retry = s.cache("b");
    let committed = retry.have.clone();
    let missing = (0..s.chunks)
        .find(|&i| committed[i] == 0 && (i % 3 == slot || (i + 1) % 3 == slot))
        .unwrap();
    // This fd accepts writes, then rejects fdatasync after the data flush.
    retry.transfer = Some(Transfer(File::create("/dev/null").unwrap()));
    let worker = s.worker("b", Some(slot), false, None);
    assert!(worker.run(retry, &Job::default()).is_err());
    let mut byte = [0];
    File::open(s.dir.path().join("b"))
        .unwrap()
        .read_exact_at(&mut byte, missing as u64 * CHUNK)
        .unwrap();
    assert_eq!(byte, [missing as u8 + 1]);
    // The failed batch reached disk, but only pre-failure marks may survive.
    assert_eq!(s.cache("b").have, committed);
    assert!(!complete(&committed, slot, 3));
    s.tick("Distributing");
    s.copy(slot, false);
    s.tick("Ready");
}

#[test]
fn fabric_save_crosses_tenants_and_survives_loss_of_origin_and_one_mirror() -> mlua::Result<()> {
    for volume in ["sb-box-root", "sb-box.disk-app-data-v.vol"] {
        fabric_save(volume)?;
    }
    Ok(())
}

fn fabric_sim(volume: &str) -> mlua::Result<Sim> {
    let mut sim = Sim::new();
    for n in ["a", "b", "c", "d"] {
        sim.join(n, 100);
    }
    let lua = sim.lua.clone();
    let globals = lua.globals();
    globals.set("null", mlua::Value::NULL)?;
    globals.set("array", lua.create_function(|_, t: mlua::Table| Ok(t))?)?;
    globals.set(
        "json_encode",
        lua.create_function(|l, t| Ok(l.from_value::<Value>(t)?.to_string()))?,
    )?;
    lua.load(include_str!("fabric.lua")).exec()?;
    lua.load(include_str!("../../controllers/fabric-stripes.lua"))
        .exec()?;
    lua.load("start(...)").call::<()>(volume)?;
    Ok(sim)
}

#[test]
fn fabric_removal_drains_caches_and_repairs_slots_before_gc() -> mlua::Result<()> {
    fabric_sim("sb-box-root")?.lua.load("evacuate()").exec()
}

fn fabric_save(volume: &str) -> mlua::Result<()> {
    let mut sim = fabric_sim(volume)?;
    let lua = sim.lua.clone();
    // d has no local mark for the dirty column. Its dense dm-clone seed
    // changed one 64 KiB block. Both owners must prove the other 63 locally.
    let old = tempfile::tempfile().unwrap();
    let seed = tempfile::tempfile().unwrap();
    for f in [&old, &seed] {
        f.set_len(CHUNKS as u64 * CHUNK).unwrap();
        f.write_all_at(&vec![7; CHUNK as usize], 0).unwrap();
        for i in 0..CHUNKS {
            f.write_all_at(&[i as u8 + 1], i as u64 * CHUNK).unwrap();
        }
    }
    seed.write_all_at(&[99], CHUNK - 1).unwrap();
    let parent = |have| Parent {
        partial: BTreeMap::new(),
        disk: old.try_clone().unwrap(),
        have,
        dev: Dev::default(),
        name: String::new(),
        dm: String::new(),
    };
    let mut marks = vec![1; CHUNKS];
    marks[0] = 0;
    marks[1] = 0;
    let mut proof = json!(parent(marks).compare(&seed, vec![true; CHUNKS], &Job::default()));
    proof["uid"] = "parent-d".into();
    lua.load("rows.d.snapshot.status.striping.reuse=...")
        .call::<()>(lua.to_value(&proof)?)?;
    let thin = Thin::open(sim.dir.path().into()).unwrap();
    sim.full_chunks = true;
    let tick = |node: &str, phase: &str| -> mlua::Result<Value> {
        lua.from_value(lua.load("return tick(...)").call((node, phase))?)
    };
    let source: Snapshot = serde_json::from_value(tick("d", "Distributing")?).unwrap();
    assert!(source.on_demand());
    for (i, n) in ["a", "b", "c"].into_iter().enumerate() {
        sim.snapshot = tick(n, "Distributing")?;
        let dst: Snapshot = serde_json::from_value(sim.snapshot.clone()).unwrap();
        assert_ne!(dst.metadata.uid, source.metadata.uid);
        let mut unpublished = dst.clone();
        unpublished.status["origin"] = Value::Null;
        assert_eq!(crate::capture(&unpublished), "");
        assert_eq!(dst.wire_uid().unwrap(), source.metadata.uid);
        let me = dst.storage_peer(n).unwrap();
        let origin = dst.storage_peer("d").unwrap();
        let peer = Source::new(
            export_id(dst.wire_uid().unwrap(), "d", "seed"),
            &me,
            &origin,
        )
        .unwrap();
        assert_eq!(peer.id, export_id(&source.metadata.uid, "d", "seed"));
        assert!(nvme::address(peer.addr[0]).contains("traddr=10.1.0.4,"));
        assert_eq!(sim.slots()[i].node, n);
        let (uid, proof) = Reuse::published(&dst).unwrap();
        assert_eq!(uid, ["parent-uid", "parent-b", "parent-c"][i]);
        let local = parent(
            (0..CHUNKS)
                .map(|j| u8::from(owners(j, 3).contains(&i)))
                .collect(),
        );
        let mut local = local.reusable(Reuse::deserialize(proof).unwrap()).unwrap();
        local.verify_columns(&Job::default());
        assert_eq!(local.have[0], 0, "partial match cannot be inherited");
        assert_eq!(
            local.have[1],
            u8::from(i != 0),
            "only marked matches can be inherited"
        );
        let mut map = vec![1; CHUNKS];
        map[0] = u64::MAX;
        let mut copy = sim.worker(n, Some(i), false, Some(&seed));
        copy.reuse(local, map);
        let mut cache = sim.cache(n);
        cache.transfer = Some(Transfer::open(&thin, n, true).unwrap());
        copy.run(cache, &Job::default()).unwrap();
        assert!(complete(&sim.cache(n).have, i, 3));
        let transfer = Transfer::open(&thin, n, false)
            .unwrap()
            .report(i, 3, CHUNKS)
            .unwrap();
        let dirty = i != 2;
        assert_eq!(transfer["replicatedBlocks"], u64::from(dirty));
        assert_eq!(transfer["mixedBlocks"], if dirty { 63 } else { 0 });
        assert_eq!(transfer["reusedBlocks"], [89, 90, 27][i]);
        if dirty {
            let mut buf = vec![0; CHUNK as usize];
            File::open(sim.dir.path().join(n))
                .unwrap()
                .read_exact_at(&mut buf, 0)
                .unwrap();
            assert_eq!((buf[0], buf[CHUNK as usize - 1]), (1, 99));
            assert!(buf[1..CHUNK as usize - 1].iter().all(|&v| v == 7));
        }
        let report = lua
            .to_value(&json!({"phase":"Stored", "shard":1, "shardPool":n, "transfer":transfer}))?;
        lua.load("local n,e=...; rows[n].snapshot.status.hosts[n]=e")
            .call::<()>((n, report))?;
    }
    sim.snapshot = tick("b", "Ready")?;
    lua.load("release_seed()").exec()?;
    let marks = ["a", "b", "c", "d"].map(|n| sim.cache(n).have);
    for i in 0..CHUNKS {
        assert_eq!(marks.iter().filter(|m| m[i] == 1).count(), 2);
        assert_eq!(marks[3][i], 0);
    }
    lua.load("rows.d.host.status.ready=false; rows.c.host.status.ready=false")
        .exec()?;
    sim.snapshot = tick("a", "Degraded")?;
    let mut dst: Snapshot = serde_json::from_value(sim.snapshot.clone()).unwrap();
    assert!(dst.storage_peer("c").is_none());
    dst.status["striping"]["uid"] = dst.metadata.uid.clone().into();
    assert!(dst.wire_uid().is_err());
    let reader = sim.worker("reader", None, false, None);
    for i in 0..CHUNKS {
        let mut byte = [0];
        reader
            .raw_chunk(i)
            .unwrap()
            .file
            .read_exact_at(&mut byte, 0)
            .unwrap();
        assert_eq!(byte[0], i as u8 + 1);
    }
    lua.load("finish()").exec()
}

#[test]
fn reusable_seed_columns_publish_receipts_without_starting_a_reader() {
    let mut s = Sim::new();
    s.join("dst", 10);
    let thin = Thin::open(s.dir.path().into()).unwrap();
    let mut dst = s.cache("dst");
    dst.transfer = Some(Transfer::open(&thin, "dst", true).unwrap());
    let readers = Readers::new();
    let disk = tempfile::tempfile().unwrap();
    disk.set_len(CHUNKS as u64 * CHUNK).unwrap();
    disk.write_all_at(&[7], 0).unwrap();
    let parent = Parent {
        disk,
        have: vec![1; CHUNKS],
        partial: BTreeMap::new(),
        dev: Dev::default(),
        name: String::new(),
        dm: String::new(),
    };
    let mut map = vec![0; CHUNKS];
    map[0] = 1;
    let copy = Copy {
        slot: Some(0),
        width: 3,
        source: CopySource::Seed {
            peer: readers.peer(Arc::new(()), |_, reply| {
                reply.send(Err("seed offline".into())).unwrap()
            }),
            parent: Some(Box::new((parent, map))),
        },
    };
    copy.run(dst, &Job::default()).unwrap();
    assert_eq!(readers.count(), 0);
    assert!(complete(&s.cache("dst").have, 0, 3));
    let mut byte = [0];
    File::open(s.dir.path().join("dst"))
        .unwrap()
        .read_exact_at(&mut byte, 0)
        .unwrap();
    assert_eq!(byte, [7]);
    let transfer = Transfer::open(&thin, "dst", false).unwrap();
    assert_eq!(
        transfer.report(0, 3, CHUNKS).unwrap(),
        json!({"reusedBlocks":1,"replicatedBlocks":0,"mixedBlocks":0})
    );
}

#[test]
fn lazy_readers_scale_with_missing_columns_and_bound_full_hydration() {
    const WIDTH: usize = 96;
    let mut s = Sim::new();
    s.chunks = WIDTH * 3;
    for (name, slot, committed) in [
        ("first", Some(0), None),
        ("last", Some(WIDTH - 1), Some(WIDTH - 2)),
        ("hydrate", None, None),
    ] {
        s.join(name, 10);
        let readers = Readers::new();
        let requests = Arc::new(std::sync::Mutex::new(BTreeSet::new()));
        let peers = (0..WIDTH)
            .map(|i| {
                let requests = requests.clone();
                supplies(i, slot, WIDTH).then(|| {
                    readers.peer(Arc::new(()), move |chunk, reply| {
                        assert!(i == chunk % WIDTH || i == (chunk + 1) % WIDTH);
                        requests.lock().unwrap().insert(i);
                        reply.send(Ok(single_block(7))).unwrap();
                    })
                })
            })
            .collect();
        let copy = Copy {
            slot,
            width: WIDTH,
            source: CopySource::Ring(peers),
        };
        if let Some(column) = committed {
            s.cache(name)
                .publish(&(column..s.chunks).step_by(WIDTH).collect::<Vec<_>>())
                .unwrap();
        }
        let dst = s.cache(name);
        assert!(copy.needed(&dst.have).next().is_some());
        assert_eq!(readers.count(), 0, "planning started peer threads");
        copy.run(dst, &Job::default()).unwrap();
        let used = requests.lock().unwrap();
        match slot {
            Some(0) => assert_eq!(*used, BTreeSet::from([1, WIDTH - 1])),
            Some(_) => assert_eq!(*used, BTreeSet::from([0])),
            None => assert_eq!(used.len(), WIDTH),
        }
        assert_eq!(readers.count(), used.len().min(readers::MAX_READERS));
        let marks = s.cache(name).have;
        assert!(slot.map_or_else(
            || marks.iter().all(|&b| b == 1),
            |i| complete(&marks, i, WIDTH)
        ));
    }
}

#[test]
fn wide_ring_repair_and_inherited_placement() {
    for width in [32, 64, 96] {
        let mut s = Sim::new();
        s.chunks = 2 * width + 5; // two complete turns and a partial tail
        s.snapshot["metadata"] = json!({"namespace":"ns", "uid":"base-uid"});
        for i in 0..width {
            let node = format!("storage-{i:03}");
            s.join(&node, 500_000 + i * 1024);
            s.hosts.get_mut(&node).unwrap()["status"]["session"] = format!("{node}/lease/1").into();
        }
        s.tick("Distributing");
        let original = s.slots();
        assert_eq!(original.len(), width);
        s.snapshot["status"]["origin"] = original[0].node.clone().into();
        for (i, slot) in original.iter().enumerate() {
            assert_eq!(slot.node, format!("storage-{:03}", width - i - 1));
            s.copy(i, false);
            let marks = s.cache(&slot.node).have;
            for (j, mark) in marks.into_iter().enumerate() {
                assert_eq!(mark == 1, j % width == i || (j + 1) % width == i);
            }
        }
        s.tick("Ready");

        // Lose the last disk and restart the first without observing it down.
        // The stale wraparound mirror must not authorize spare replacement.
        let last = width - 1;
        let first = &original[0].node;
        s.join("spare", 900_000);
        s.hosts.remove(&original[last].node);
        s.hosts.get_mut(first).unwrap()["status"]["session"] = "new-session".into();
        s.tick("Unavailable");
        assert_eq!(s.slots()[last].node, original[last].node);
        assert_eq!(s.slots()[0].generation, 2);
        let chunk = 2 * width - 1;
        assert!(
            s.worker("reader", None, false, None)
                .raw_chunk(chunk)
                .is_err()
        );
        s.copy(0, false);
        s.tick("Degraded");
        assert_eq!(s.slots()[last].node, "spare");
        // Only the mirror can serve these second-turn chunks, including
        // the one whose mirror index is above 63 on the widest ring.
        let mut reader = s.worker("reader", None, false, None);
        reader.peers_mut()[last - 2] = None;
        for j in [chunk - 2, chunk] {
            let mut byte = [0];
            reader
                .raw_chunk(j)
                .unwrap()
                .file
                .read_exact_at(&mut byte, 0)
                .unwrap();
            assert_eq!(byte, [j as u8 + 1]);
        }
        drop(reader);
        s.copy(last, true);
        s.tick("Degraded");
        s.copy(last, false);
        s.tick("Ready");

        // Save from a Volume outside the ring. Even a new, emptier source
        // must not displace the repaired parent slots or copy generations.
        let repaired = s.slots();
        s.join("capture", 1_000_000);
        s.lua
            .globals()
            .set("base", s.lua.to_value(&s.snapshot).unwrap())
            .unwrap();
        s.volume("disk-uid", "capture");
        s.lua
            .load("volume.spec={snapshot='base'}; volume.status={snapshotUID='base-uid'}")
            .exec()
            .unwrap();
        s.snapshot = json!({"metadata":{"namespace":"ns"}, "spec":{"volume":"disk","striping":{}}, "status":{}});
        s.tick("Distributing");
        assert_eq!(s.snapshot["status"]["striping"]["source"], "capture");
        let inherited = s.slots();
        assert_eq!(inherited.len(), width);
        for (slot, parent) in inherited.iter().zip(repaired) {
            assert_eq!(slot.node, parent.node);
            assert_eq!(slot.generation, 1);
        }
    }
}

#[test]
fn coverage_across_ring_boundary_and_spare_repair() {
    let mut s = Sim::new();
    s.snapshot["spec"]["striping"] = json!({"width":4,"cachePolicy":"OnDemand"});
    for n in ["a", "b", "c"] {
        s.join(n, 10);
    }
    s.tick("Pending");
    s.join("d", 10);
    s.join("e", 10);
    s.tick("Distributing");
    assert_eq!(s.slots().len(), 4);
    assert!(s.snapshot["metadata"]["labels"]["hosts.compute.tenon.io/e"].is_null());
    s.snapshot["status"]["origin"] = "a".into();
    for i in 0..4 {
        s.copy(i, false);
    }
    s.tick("Ready");

    // Opposite gaps still leave one copy of every chunk.
    for n in ["a", "c"] {
        s.snapshot["status"]["hosts"][n]["phase"] = "Pending".into();
    }
    s.tick("Degraded");
    for n in ["a", "c"] {
        s.snapshot["status"]["hosts"][n]["phase"] = "Hydrating".into();
    }
    s.tick("Ready");

    let a = s.hosts.remove("a").unwrap();
    s.hosts.remove("d");
    s.tick("Unavailable");
    s.join("z", 5);
    s.tick("Unavailable");
    assert_eq!(s.slots()[0].node, "a");
    assert_eq!(s.slots()[3].node, "d");
    s.hosts.insert("a".into(), a);
    s.tick("Unavailable"); // old acknowledgement cannot restore coverage
    s.copy(0, false);
    s.tick("Degraded");
    assert_eq!(s.slots()[3].node, "e");
    // The spare completes and exports, then loses power before its owner
    // patch reaches the API. An export alone must not restore coverage.
    s.worker("e", Some(3), false, None)
        .run(s.cache("e"), &Job::default())
        .unwrap();
    s.cache("e").seal().unwrap();
    s.snapshot["status"]["hosts"]["e"] =
        json!({"phase":"Copying","shardPool":"e","exports":[{"host":"b"}]});
    s.tick("Degraded");
    let slot = &s.slots()[3];
    assert_eq!(slot.node, "e");
    assert!(complete(&s.cache("e").have, 3, 4));
    s.snapshot["status"]["hosts"]["e"]["shard"] = slot.generation.into();
    s.tick("Ready");
}

#[test]
fn concurrent_backfills_keep_durable_shards_across_peer_changes() {
    let mut s = Sim::new();
    for n in ["a", "b", "c", "d"] {
        s.join(n, 10);
    }
    s.tick("Distributing");
    s.snapshot["status"]["origin"] = "a".into();
    for i in 0..4 {
        s.copy(i, false);
    }
    s.tick("Ready");
    let slots = s.slots();
    let owners = &slots[..3];
    let view = s.dir.path().join("view");
    File::create(&view).unwrap();
    s.snapshot["status"]["hosts"]["a"]["phase"] = "Hydrating".into();

    let inputs = |slots: &[Slot], copy: &Copy| {
        let CopySource::Ring(readers) = &copy.source else {
            panic!("expected ring copy")
        };
        let peers: Vec<_> = slots
            .iter()
            .zip(readers)
            .map(|(p, peer)| {
                peer.as_ref().map(|_| Source {
                    id: subsystem(&export_id("snap", &p.node, "shard"), p.generation),
                    addr: vec![],
                    public: String::new(),
                })
            })
            .collect();
        Backfill {
            generation: 1,
            slot: None,
            width: peers.len(),
            routes: Routes::ring(None, &peers),
        }
    };
    // Pause all three readers after a committed fill. First d starts
    // exporting to them, then its slot is repaired onto a spare.
    for round in 0..2 {
        let mut active = vec![];
        for (i, p) in owners.iter().enumerate() {
            let mut copy = s.worker(&p.node, None, false, None);
            if round == 0 {
                copy.peers_mut()[3] = None;
            }
            let job = Job::new(Kind::Backfill(Arc::new(inputs(&slots, &copy))));
            let dst = s.cache(&p.node);
            let chunk = (i + 1) % 4 + round * 4;
            assert_eq!(dst.have[chunk], 0);
            copy.raw_chunk(chunk).unwrap().put(&dst.raw, chunk).unwrap();
            dst.publish(&[chunk]).unwrap();
            active.push((copy, job, dst));
        }
        if round == 1 {
            s.hosts.remove("d");
            s.join("e", 10);
            s.tick("Degraded");
            assert_eq!(s.slots()[3].node, "e");
            s.copy(3, false);
            s.tick("Ready");
        }
        for (p, (copy, job, dst)) in owners.iter().zip(active) {
            let n = &p.node;
            let next = inputs(&s.slots(), &s.worker(n, None, false, None));
            let mine = &s.snapshot["status"]["hosts"][n];
            let mut patch = pending_status(n, "waiting for stripes");
            let entry = &mut patch["hosts"][n];
            let mounted = mounted_reader(true, mine, &view, entry).unwrap();
            entry["shard"] = mine["shard"].clone();
            entry["shardPool"] = mine["shardPool"].clone();
            assert!(!cancel_worker(
                &job,
                Some(&inputs(&slots, &copy)),
                mounted,
                entry
            ));
            assert!(cancel_worker(&job, Some(&next), mounted, entry));
            assert!(job.stopped());
            copy.run(dst, &job).unwrap();
            assert_eq!(
                entry["phase"],
                if n == "a" { "Hydrating" } else { "Stored" }
            );
            s.snapshot["status"]["hosts"][n] = entry.take();
            s.tick("Ready"); // even a single transient Pending loses the acknowledgement
        }
    }
    for p in owners {
        let n = &p.node;
        s.worker(n, None, false, None)
            .run(s.cache(n), &Job::default())
            .unwrap();
        assert_eq!(s.cache(n).have, vec![1; CHUNKS]);
        let disk = File::open(s.dir.path().join(n)).unwrap();
        for i in 0..CHUNKS {
            let mut byte = [0];
            disk.read_exact_at(&mut byte, i as u64 * CHUNK).unwrap();
            assert_eq!(byte, [i as u8 + 1]);
        }
    }
}

#[test]
fn demand_path_changes_only_restart_repairs_that_use_the_peer() {
    let mut peers: Vec<_> = (0..6)
        .map(|i| {
            Some(Source {
                id: format!("shard-{i}"),
                addr: vec![],
                public: String::new(),
            })
        })
        .collect();
    let repair = Routes::ring(Some(0), &peers);
    let hydrate = Routes::ring(None, &peers);
    peers[3] = None;
    assert_eq!(Routes::ring(Some(0), &peers), repair);
    assert_ne!(Routes::ring(None, &peers), hydrate);
    peers[5].as_mut().unwrap().public = "replacement".into();
    assert_ne!(Routes::ring(Some(0), &peers), repair);
    peers[5].as_mut().unwrap().public.clear();
    peers[1] = None;
    assert_ne!(Routes::ring(Some(0), &peers), repair);
}

#[test]
fn same_slot_return_refreshes_reader_without_an_offline_event() {
    let mut me = host::Host::default();
    me.spec.underlays.push(host::Underlay {
        name: "storage".into(),
        storage_address: "10.0.0.1".into(),
        ..Default::default()
    });
    let mut peer = me.clone();
    peer.spec.underlays[0].storage_address = "10.0.0.2".into();
    peer.status = json!({"storage":{"publicKey":"first"}});
    let route = |h: &host::Host| Source::new(export_id("snap", "b", "shard"), &me, h).unwrap();
    let original = route(&peer);
    peer.status["storage"]["freeMiB"] = 1024.into();
    assert_eq!(route(&peer), original);
    peer.spec.underlays[0].storage_address = "10.0.0.3".into();
    let moved = route(&peer);
    assert_ne!(moved, original);
    peer.status["storage"]["publicKey"] = "replacement".into();
    assert_ne!(route(&peer), moved);
}

#[test]
fn delayed_reader_cannot_reconnect_to_a_different_slot() {
    let mut s = Sim::new();
    for n in ["a", "b", "c"] {
        s.join(n, 10);
    }
    s.tick("Distributing");
    s.snapshot["status"]["origin"] = "a".into();
    for i in 0..3 {
        s.copy(i, false);
    }
    s.tick("Ready");
    let mut stale = s.worker("reader", None, false, None);
    let id = export_id("snapshot", "a", "shard");
    let requested = subsystem(&id, s.slots()[0].generation);

    // Lose a, repair onto d, then reuse a with a fresh disk in c's slot.
    s.hosts.remove("a");
    s.join("d", 10);
    s.tick("Degraded");
    s.copy(0, false);
    s.tick("Ready");
    fs::remove_file(s.dir.path().join("a.ready")).unwrap();
    s.join("a", 10);
    s.hosts.remove("c");
    s.tick("Degraded");
    assert_eq!(s.slots()[2].node, "a");
    s.copy(2, false);
    s.tick("Ready");

    // Delay the first connection until now. Chunk zero is a hole on the
    // new a, so only a rejected connection makes the copier try mirror b.
    let offered = subsystem(&id, s.slots()[2].generation);
    let disk = File::open(s.dir.path().join("a")).unwrap();
    let map: Vec<_> = s.cache("a").have.into_iter().map(u64::from).collect();
    assert_eq!(map[0], 0);
    let (tx, rx) = Readers::new().channel();
    stale.peers_mut()[0] = Some(tx);
    let peer = thread::spawn(move || {
        let (chunk, reply) = rx.recv().unwrap();
        reply
            .send(if requested == offered {
                read_chunk(&disk, &map, chunk)
            } else {
                Err("retired subsystem".into())
            })
            .unwrap();
    });
    let mut byte = [0];
    stale
        .raw_chunk(0)
        .unwrap()
        .file
        .read_exact_at(&mut byte, 0)
        .unwrap();
    assert_eq!(byte, [1]);
    peer.join().unwrap();
}

#[test]
fn incremental_save() {
    let mut s = Sim::new();
    s.full_chunks = true;
    for n in ["a", "b", "c"] {
        s.join(n, 10);
    }
    s.snapshot["metadata"] = json!({"namespace":"ns", "uid":"parent"});
    s.snapshot["spec"]["volume"] = "disk".into();
    s.lua
        .load(
            r#"
        volume = {metadata={labels={["compute.tenon.io/node"]="a"}},
                  spec={snapshot="base"}, status={snapshotUID="old"}}
        base = {metadata={uid="new"},status={striping={slots={{node="c"},{node="a"},{node="b"}}}}}
    "#,
        )
        .exec()
        .unwrap();
    s.tick("Distributing");
    assert_eq!(s.slots()[0].node, "a"); // same name, different UID
    s.snapshot["status"] = json!({"hosts":{}});
    s.lua.load("base.metadata.uid='old'").exec().unwrap();
    s.tick("Distributing");
    assert_eq!(s.slots()[0].node, "c");
    s.snapshot["status"]["origin"] = "a".into();

    // The parent differs inside a chunk, and has nonzero bytes in a block
    // discarded by the child. One more chunk lacks a durable source mark.
    let old = s.dir.path().join("old");
    let seed = tempfile::tempfile().unwrap();
    let disk = File::create(&old).unwrap();
    for f in [&disk, &seed] {
        f.set_len(CHUNKS as u64 * CHUNK).unwrap();
        for i in 0..CHUNKS {
            f.write_all_at(&[i as u8 + 1], i as u64 * CHUNK).unwrap();
        }
    }
    disk.write_all_at(&[99], 3 * CHUNK - 1).unwrap();
    seed.write_all_at(&[88], 5 * CHUNK + 17).unwrap();
    drop(disk);
    let parent = |have| Parent {
        partial: BTreeMap::new(),
        disk: File::open(&old).unwrap(),
        have,
        dev: Dev::default(),
        name: String::new(),
        dm: String::new(),
    };
    let mut marks = vec![1; CHUNKS];
    marks[7] = 0;
    let xml = r#"<superblock data_block_size="128"><diff left="0" right="1">
        <same begin="0" length="191"/>
        <left_only begin="191" length="1"/>
        <same begin="384" length="2240"/>
    </diff></superblock>"#;
    let runs = parent(marks).unchanged(&seed, 1, xml, &Job::default());
    assert_eq!(runs.full, "5bffffffff01"); // chunks 2 and 5 changed; 7 is absent
    let thin = Thin::open(s.dir.path().into()).unwrap();
    for (slot, p) in s.slots().iter().enumerate() {
        let mut local = parent(
            (0..CHUNKS)
                .map(|i| u8::from(owners(i, 3).contains(&slot)))
                .collect(),
        );
        local.have[10] = 0; // receiver lost one chunk
        runs.apply(&mut local).unwrap();
        let (tx, rx) = Readers::new().channel();
        let src = seed.try_clone().unwrap();
        let peer = thread::spawn(move || {
            let mut reads = BTreeSet::new();
            for (i, reply) in rx {
                assert!(reads.insert(i));
                let data = stage_chunk(&src, &[1; CHUNKS], i, Some(&reply)).map_err(io);
                reply.send(data).unwrap();
            }
            reads
        });
        let copy = Copy {
            slot: Some(slot),
            width: 3,
            source: CopySource::Seed {
                peer: tx,
                parent: Some(Box::new((local, vec![1; CHUNKS]))),
            },
        };
        // Interrupt with old sectors in both a reusable chunk and the
        // discarded tail. A previously published chunk must survive recovery.
        let mut interrupted = s.cache(&p.node);
        let transfer = Transfer::open(&thin, &p.node, true).unwrap();
        transfer.record(0, 1, 0).unwrap();
        transfer.record(2, 0, u64::MAX).unwrap(); // interrupted before the mark
        interrupted.transfer = Some(transfer);
        interrupted.raw.write_all_at(&[1], 0).unwrap();
        interrupted.publish(&[0]).unwrap();
        for pos in [2 * CHUNK - 1, 3 * CHUNK - 1] {
            interrupted.raw.write_all_at(&[99], pos).unwrap();
        }
        drop(interrupted);
        let mut dst = s.cache(&p.node);
        let resume = || Transfer::open(&thin, &p.node, false).unwrap();
        assert!(resume().report(slot, 3, CHUNKS).is_none());
        dst.transfer = Some(resume());
        let old_map = allocation_mask("c 0 1\nc 127 1\nc 191 1\n", CHUNKS).unwrap();
        dst.clear_unmarked(&old_map).unwrap();
        copy.run(dst, &Job::default()).unwrap();
        // The receiver can verify chunk 7 even without a seed-side mark.
        // Chunk 10 has no receiver mark and still needs the seed.
        let expected = [2, 5, 10]
            .into_iter()
            .filter(|i| owners(*i, 3).contains(&slot))
            .collect();
        assert_eq!(peer.join().unwrap(), expected);
        let cache = s.cache(&p.node); // reopen without worker state
        assert!(complete(&cache.have, slot, 3));
        let transfer = resume().report(slot, 3, CHUNKS).unwrap();
        let replicated = [5, 10]
            .into_iter()
            .filter(|&i| owners(i, 3).contains(&slot))
            .count();
        assert_eq!(transfer["replicatedBlocks"], replicated);
        assert_eq!(transfer["reusedBlocks"], [27, 28, 27][slot] - replicated);
        assert_eq!(transfer["mixedBlocks"], 0);
        let raw = File::open(s.dir.path().join(&p.node)).unwrap();
        for (chunk, pos, want) in [
            (0, 0, 1),
            (1, 2 * CHUNK - 1, 0),
            (2, 3 * CHUNK - 1, 0),
            (5, 5 * CHUNK + 17, 88),
        ] {
            if cache.have[chunk] == 1 {
                let mut byte = [0];
                raw.read_exact_at(&mut byte, pos).unwrap();
                assert_eq!(byte, [want]);
            }
        }
        s.snapshot["status"]["hosts"][&p.node] =
            json!({"shardPool":p.node,"shard":1,"phase":"Stored"});
    }
    fs::remove_file(old).unwrap();
    drop(seed);
    s.tick("Ready");
    s.join("d", 20);
    s.hosts.remove("c");
    s.tick("Degraded");
    s.copy(0, true);
    s.tick("Degraded");
    s.copy(0, false);
    s.tick("Ready");
    save_from_repaired_ring(s);
}

fn save_from_repaired_ring(mut s: Sim) {
    // Restore on a from the repaired ring. With b down, only the replacement
    // d can supply chunk 5. Fork the restored bytes into the next save.
    let restore = |s: &Sim, node: &str| {
        s.worker(node, None, false, None)
            .run(s.cache(node), &Job::default())
            .unwrap();
        assert_eq!(s.cache(node).have, vec![1; CHUNKS]);
        File::open(s.dir.path().join(node)).unwrap()
    };
    let b = s.hosts.remove("b").unwrap();
    s.tick("Degraded");
    let restored = restore(&s, "a");
    let mut byte = [0];
    restored.read_exact_at(&mut byte, 5 * CHUNK + 17).unwrap();
    assert_eq!(byte, [88]);
    restored.read_exact_at(&mut byte, 3 * CHUNK - 1).unwrap();
    assert_eq!(byte, [0]);
    s.hosts.insert("b".into(), b);
    s.tick("Degraded");
    s.copy(2, false);
    s.tick("Ready");

    let next = tempfile::tempfile().unwrap();
    std::io::copy(&mut &restored, &mut &next).unwrap();
    next.write_all_at(&[77], 3 * CHUNK - 1).unwrap();
    let local = |node: &str| Parent {
        partial: BTreeMap::new(),
        disk: File::open(s.dir.path().join(node)).unwrap(),
        have: s.cache(node).have,
        dev: Dev::default(),
        name: String::new(),
        dm: String::new(),
    };
    let runs = local("a").unchanged(&next, 1, "", &Job::default());
    assert_eq!(runs.full, "fbffffffff01"); // only chunk 2 changed
    let mut child = Sim::new();
    child.full_chunks = true;
    for n in ["a", "b", "d"] {
        child.join(n, 10);
    }
    child.snapshot["metadata"]["namespace"] = "ns".into();
    child.snapshot["spec"]["volume"] = "disk".into();
    child
        .lua
        .globals()
        .set("base", child.lua.to_value(&s.snapshot).unwrap())
        .unwrap();
    child.volume("v2", "a");
    child
        .lua
        .load("volume.spec={snapshot='base'}; volume.status={snapshotUID='parent'}")
        .exec()
        .unwrap();
    child.tick("Distributing");
    child.snapshot["status"]["origin"] = "a".into();
    // Inherit placement, not the repaired parent's generation history.
    assert_eq!(s.snapshot["status"]["striping"]["generation"], 3);
    assert_eq!(child.snapshot["status"]["striping"]["generation"], 1);
    for (i, slot) in child.slots().iter().enumerate() {
        let n = &slot.node;
        assert_eq!(n, &s.slots()[i].node);
        assert_eq!(slot.generation, 1);
        let mut copy = child.worker(n, Some(i), false, Some(&next));
        if n != "a" {
            let mut p = local(n);
            runs.apply(&mut p).unwrap();
            // The parent disk fails after reading its marks. The immutable
            // seed must supply this mirror before the child is acknowledged.
            if n == "d" {
                p.disk = tempfile::tempfile().unwrap();
            }
            copy.reuse(p, vec![1; CHUNKS]);
        }
        copy.run(child.cache(n), &Job::default()).unwrap();
        assert!(complete(&child.cache(n).have, i, 3));
        child.snapshot["status"]["hosts"][n] =
            json!({"shardPool":n,"shard":slot.generation,"phase":"Stored"});
        if n == "d" {
            // Lose the first acknowledged disk before the other mirrors finish.
            let disk = File::open(child.dir.path().join(n)).unwrap();
            disk.read_exact_at(&mut byte, 3 * CHUNK - 1).unwrap();
            assert_eq!(byte, [77]);
            disk.read_exact_at(&mut byte, 5 * CHUNK + 17).unwrap();
            assert_eq!(byte, [88]);
            child.pools.get_mut(n).unwrap()[0]["status"]["phase"] = "Failed".into();
            child.tick("Distributing");
            assert!(child.slots()[i].offline);
        }
    }
    // All three reports say Stored, but d returned blank. Require a fresh
    // seed copy before publication, even on a second reconciliation.
    fs::remove_file(child.dir.path().join("d.ready")).unwrap();
    child.join("d", 10);
    child.tick("Distributing");
    child.tick("Distributing");
    assert_eq!(child.slots()[0].generation, 2);
    assert!(!child.slots()[0].stored(&child.snapshot["status"]["hosts"]["d"]));
    child.copy_from(0, false, Some(&next));
    child.tick("Ready");
    drop(restored);
    drop(s);
    drop(next);
    child.lua.load("base=nil; volume=nil").exec().unwrap();

    // Lose d's disk, including the marks. A stale Stored report must not
    // count after the pool returns or after a partial rebuild and restart.
    child.pools.get_mut("d").unwrap()[0]["status"]["phase"] = "Failed".into();
    child.tick("Degraded");
    fs::remove_file(child.dir.path().join("d.ready")).unwrap();
    child.join("d", 10);
    child.tick("Degraded");
    assert_eq!(child.slots()[0].generation, 3);
    child.copy(0, true);
    child.tick("Degraded");
    child.copy(0, false);
    child.tick("Ready");
    child.hosts.remove("b");
    child.tick("Degraded");
    let disk = restore(&child, "a");
    let mut bytes = vec![0; CHUNK as usize];
    let mut expected = vec![0; CHUNK as usize];
    for i in 0..CHUNKS {
        expected.fill(0);
        expected[0] = i as u8 + 1;
        if i == 2 {
            expected[CHUNK as usize - 1] = 77;
        }
        if i == 5 {
            expected[17] = 88;
        }
        disk.read_exact_at(&mut bytes, i as u64 * CHUNK).unwrap();
        assert!(bytes == expected, "wrong restored chunk {i}");
    }
}

#[test]
fn replace_during_distribution_only_from_a_complete_seed() {
    let mut s = Sim::new();
    for n in ["a", "b", "c"] {
        s.join(n, 10);
    }
    s.tick("Distributing");
    s.join("d", 20);
    s.hosts.remove("c");
    s.snapshot["status"]["origin"] = "a".into();
    s.tick("Distributing");
    assert_eq!(s.slots()[2].node, "d");
    for i in 0..3 {
        s.copy(i, false);
    }
    s.tick("Ready");
}

#[test]
fn short_sparse_seed_only_commits_complete_siblings() {
    let dir = tempfile::tempdir().unwrap();
    let thin = Thin::open(dir.path().into()).unwrap();
    let disk = tempfile::NamedTempFile::new_in(dir.path()).unwrap();
    disk.as_file().set_len(3 * CHUNK).unwrap();
    let cache = || Cache::open(&thin, "shard", disk.path().to_str().unwrap(), 3).unwrap();
    let seed = tempfile::tempfile().unwrap();
    seed.write_all_at(&[7], 0).unwrap();
    seed.write_all_at(&[8], CHUNK).unwrap();
    seed.set_len(2 * CHUNK - 1).unwrap();
    let run = || {
        let copy = Copy {
            slot: None,
            width: 4,
            source: CopySource::Local(seed.try_clone().unwrap(), vec![1, 1 | (1 << 63), 0]),
        };
        copy.run(cache(), &Job::default())
    };
    assert!(run().is_err());
    assert_eq!(cache().have, [1, 0, 1]);
    let mut byte = [0];
    disk.as_file().read_exact_at(&mut byte, CHUNK).unwrap();
    assert_eq!(byte, [8]); // The first run reached disk before the last ran short.
    seed.write_all_at(&[9], 2 * CHUNK - 1).unwrap();
    run().unwrap();
    assert_eq!(cache().have, [1, 1, 1]);
    disk.as_file()
        .read_exact_at(&mut byte, 2 * CHUNK - 1)
        .unwrap();
    assert_eq!(byte, [9]);
}

#[test]
fn copy_reuses_workers_across_batches_and_resumes_only_failed_chunks() {
    let mut sim = Sim::new();
    sim.chunks = COPY_WORKERS * 64 + 3;
    sim.join("dst", 10);
    let dst = sim.cache("dst");
    let threads = std::sync::Mutex::new(HashSet::new());
    let job = Job::default();
    let bad = COPY_WORKERS + 1;
    let write = |i: usize| {
        threads.lock().unwrap().insert(thread::current().id());
        if i == bad {
            return Ok(Chunk::Unavailable("lost mirror".into()));
        }
        dst.raw.write_all_at(&[7], i as u64 * CHUNK).unwrap();
        Ok(Chunk::Written)
    };
    assert_eq!(
        dst.copy(&job, 0..sim.chunks, write).unwrap_err(),
        "lost mirror"
    );
    assert_eq!(threads.into_inner().unwrap().len(), COPY_WORKERS);
    let retry = sim.cache("dst");
    let copy = Copy {
        width: 3,
        slot: None,
        source: CopySource::Local(tempfile::tempfile().unwrap(), vec![0; sim.chunks]),
    };
    assert_eq!(copy.needed(&retry.have).collect::<Vec<_>>(), [bad]);
    copy.run(retry, &job).unwrap();
    assert_eq!(job.percent.load(Ordering::Relaxed), 100);
    assert_eq!(sim.cache("dst").have, vec![1; sim.chunks]);
}

#[test]
fn cancellation_drains_only_the_inflight_batch() {
    let mut sim = Sim::new();
    sim.join("dst", 10);
    let dst = sim.cache("dst");
    let job = Job::default();
    dst.copy(&job, 0..sim.chunks, |i| {
        if i == COPY_WORKERS {
            job.cancel();
        }
        dst.raw.write_all_at(&[7], i as u64 * CHUNK).unwrap();
        Ok(Chunk::Written)
    })
    .unwrap();
    let marks = sim.cache("dst").have;
    assert_eq!(marks[..2 * COPY_WORKERS], [1; 2 * COPY_WORKERS]);
    assert!(marks[2 * COPY_WORKERS..].iter().all(|&m| m == 0));
}

#[test]
fn partial_repair_keeps_reachable_half() {
    let mut sim = Sim::new();
    sim.join("a", 10);
    let (tx, rx) = Readers::new().channel();
    let peer = thread::spawn(move || {
        for (i, reply) in rx {
            assert_eq!(i % 4, 1);
            reply.send(Ok(single_block(i as u8))).unwrap();
        }
    });
    Copy {
        slot: Some(1),
        width: 4,
        source: CopySource::Ring(vec![None, None, Some(tx), None]),
    }
    .run(sim.cache("a"), &Job::default())
    .unwrap();
    peer.join().unwrap();
    let have = sim.cache("a").have;
    assert!(!complete(&have, 1, 4));
    for (i, mark) in have.into_iter().enumerate() {
        assert_eq!(mark, u8::from(i % 4 == 1));
    }
}

#[test]
fn cold_retirement_and_same_host_repair() {
    for lost in 0..3 {
        let mut s = Sim::new();
        s.snapshot["metadata"]["uid"] = "save".into();
        for n in ["a", "b", "c"] {
            s.join(n, 10);
        }
        s.tick("Distributing");
        s.snapshot["status"]["origin"] = "a".into();
        for i in 0..3 {
            s.copy(i, false);
        }
        s.tick("Ready");
        let node = s.slots()[lost].node.clone();
        let covered =
            |s: &Sim| covered_elsewhere(&Snapshot::deserialize(&s.snapshot).unwrap(), &node);
        assert!(!covered(&s));
        let old = s.snapshot["status"]["hosts"][&node].clone();
        s.pools.get_mut(&node).unwrap()[0]["metadata"]["deletionTimestamp"] = "now".into();
        s.tick("Degraded");
        assert!(covered(&s));
        let thin = Thin::open(s.dir.path().into()).unwrap();
        let name = "snapshot-save-shard";
        fs::write(thin.dir.join(name), format!("{node} 0 1 - - ")).unwrap();
        let marks = format!("{node}.ready");
        fs::rename(
            thin.dir.join(&marks),
            thin.dir.join(format!("{name}.ready")),
        )
        .unwrap();
        let retire = || {
            crate::retire::quarantine(
                &thin,
                &node,
                &node,
                &HashSet::new(),
                &HashSet::from(["save".into()]),
                "",
            )
        };
        retire().unwrap();
        retire().unwrap(); // restart before finalizer removal
        assert!(!thin.dir.join(format!("{name}.ready")).exists());
        assert!(thin.checked(name).unwrap().is_none());
        s.join(&node, 10); // same name and capacity, all blank
        s.pools.get_mut(&node).unwrap()[0]["metadata"]["uid"] = "replacement".into();
        s.tick("Degraded"); // stale host status still points to the old pool
        s.snapshot["status"]["hosts"][&node] =
            json!({"phase":"Pending", "shardPool":"replacement"});
        s.tick("Degraded");
        s.snapshot["status"]["hosts"][&node] = old;
        s.snapshot["status"]["hosts"][&node]["shardPool"] = "replacement".into();
        s.tick("Degraded"); // stale generation cannot acknowledge a new disk
        s.copy(lost, true);
        s.snapshot["status"]["hosts"][&node]["shardPool"] = "replacement".into();
        s.tick("Degraded");
        s.copy(lost, false);
        s.snapshot["status"]["hosts"][&node]["shardPool"] = "replacement".into();
        s.tick("Ready"); // oracle checks both owners' bytes for every chunk
    }
}

#[test]
fn repair() {
    let seeds = std::env::var("STRIPE_SEED")
        .map(|s| vec![s.parse::<usize>().unwrap()])
        .unwrap_or_else(|_| (0..12).collect());
    for seed in seeds {
        eprintln!("STRIPE_SEED={seed}");
        let mut s = Sim::new();
        let mut state = seed as u64;
        let mut draw = |n| {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            (state >> 32) as usize % n
        };
        let width = 3 + draw(3);
        let i = draw(width);
        s.join("a", 10);
        s.join("b", 20);
        s.tick("Pending");
        for n in &['c', 'd', 'e'][..width - 2] {
            s.join(&n.to_string(), 10);
        }
        s.tick("Distributing");
        assert_eq!(s.slots()[0].node, "b");
        assert_eq!(s.slots()[1].node, "a");
        s.snapshot["status"]["origin"] = "b".into();
        for j in 0..width {
            s.tick("Distributing");
            s.copy((i + j) % width, false);
        }
        s.tick("Ready");
        let original = s.slots();
        let n = &original[i].node;
        let old = s.snapshot["status"]["hosts"][n].clone();
        s.snapshot["status"]["hosts"][n]["phase"] = "Pending".into();
        s.tick("Degraded");
        s.snapshot["status"]["hosts"][n] = old.clone();
        s.pools
            .get_mut(n)
            .unwrap()
            .push(json!({"metadata":{"uid":"other"},"status":{"phase":"Ready","freeMiB":999}}));
        s.pools.get_mut(n).unwrap()[0]["status"]["phase"] = "Failed".into();
        s.tick("Degraded");
        if draw(2) == 0 {
            fs::remove_file(s.dir.path().join(format!("{n}.ready"))).unwrap();
            File::create(s.dir.path().join(n)).unwrap();
        }
        s.pools.get_mut(n).unwrap()[0]["status"]["phase"] = "Ready".into();
        s.tick("Degraded");
        s.tick("Degraded"); // replayed acknowledgement from before the outage
        s.copy(i, false);
        s.tick("Ready");
        s.join("z", 999);
        s.tick("Ready");
        if seed % 2 == 0 {
            s.hosts.get_mut(n).unwrap()["status"]["ready"] = false.into();
        } else {
            s.pools.get_mut(n).unwrap()[0]["status"]["phase"] = "Failed".into();
        }
        s.tick("Degraded");
        assert_eq!(s.slots()[i].node, "z");
        s.copy(i, true);
        s.snapshot["status"]["hosts"]["z"]["shard"] = old["shard"].clone();
        s.tick("Degraded");
        s.join("y", 500);
        let neighbour = &original[(i + 1) % width].node;
        s.hosts.get_mut(neighbour).unwrap()["status"]["ready"] = false.into();
        s.tick("Unavailable");
        assert_eq!(&s.slots()[(i + 1) % width].node, neighbour);
        s.hosts.get_mut(neighbour).unwrap()["status"]["ready"] = true.into();
        s.tick("Unavailable");
        s.copy((i + 1) % width, false);
        s.copy(i, false);
        s.tick("Ready");

        // Destroy the bytes and completion file, then return an empty disk.
        // Vary the order in which node, disk and stale status events arrive.
        for _ in 0..4 {
            let i = draw(width);
            let before = s.slots();
            let n = &before[i].node;
            let host_first = draw(2) == 0;
            if host_first {
                s.hosts.get_mut(n).unwrap()["status"]["ready"] = false.into();
            } else {
                s.pools.get_mut(n).unwrap()[0]["status"]["phase"] = "Failed".into();
            }
            s.tick("Degraded");
            let after = s.slots();
            assert_eq!(after.len(), width);
            for (j, p) in before.iter().enumerate() {
                if j != i {
                    assert_eq!(
                        (&after[j].node, after[j].generation),
                        (&p.node, p.generation)
                    );
                }
            }
            assert_ne!(&after[i].node, n);
            assert!(after[i].generation > before[i].generation);
            fs::remove_file(s.dir.path().join(format!("{n}.ready"))).unwrap();
            s.join(n, 100);
            s.tick("Degraded");
            if draw(2) == 0 {
                s.copy(i, true);
                s.tick("Degraded");
            }
            s.copy(i, false);
            s.tick("Ready");
        }
    }
}
