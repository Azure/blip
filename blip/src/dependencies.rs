//! Reverse edges are part of the published informer view. They identify
//! candidates; callers still check UIDs and local device state.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex};

use tenon_client::{Cached, Index, Informer, Key, Resource};
use tokio::sync::Notify;

use crate::iface::Iface;
use crate::pool::DiskPool;
use crate::snapshot::Snapshot;
use crate::vm::Vm;
use crate::volume::Volume;

pub type VolumeCache = Informer<Volume, Users>;
pub type SnapshotCache = Informer<Snapshot, Snapshots>;
pub type PoolCache = Informer<DiskPool, Uids>;

#[derive(Default)]
pub struct Users(HashMap<Key, BTreeSet<Key>>);

impl Users {
    fn replace<'a>(
        &mut self,
        user: &Key,
        old: impl Iterator<Item = &'a str> + Clone,
        new: impl Iterator<Item = &'a str> + Clone,
    ) {
        if old.clone().eq(new.clone()) {
            return;
        }
        let source = |name: &str| (user.0.clone(), name.to_owned());
        for key in old.filter(|s| !s.is_empty()).map(source) {
            if let Some(users) = self.0.get_mut(&key) {
                users.remove(user);
                if users.is_empty() {
                    self.0.remove(&key);
                }
            }
        }
        for key in new.filter(|s| !s.is_empty()).map(source) {
            self.0.entry(key).or_default().insert(user.clone());
        }
    }

    pub fn get(&self, key: &Key) -> impl Iterator<Item = &Key> {
        self.0.get(key).into_iter().flatten()
    }
}

#[derive(Default)]
pub struct Uids(pub HashMap<String, Key>);

impl<T: Resource> Index<T> for Uids {
    fn update(&mut self, key: &Key, old: Option<&T>, new: Option<&T>) {
        let old = old.map(|o| &o.meta().uid);
        let new = new.map(|o| &o.meta().uid);
        if old == new {
            return;
        }
        if let Some(uid) = old {
            self.0.remove(uid);
        }
        if let Some(uid) = new {
            self.0.insert(uid.clone(), key.clone());
        }
    }
}

#[derive(Default)]
pub struct Guests {
    disks: Users,
    taps: Users,
}

impl Index<Vm> for Guests {
    fn update(&mut self, key: &Key, old: Option<&Vm>, new: Option<&Vm>) {
        self.disks.replace(
            key,
            old.into_iter().flat_map(Vm::volumes),
            new.into_iter().flat_map(Vm::volumes),
        );
        self.taps.replace(
            key,
            old.into_iter().flat_map(Vm::interfaces),
            new.into_iter().flat_map(Vm::interfaces),
        );
    }
}

pub fn compute(vms: &Cached<Vm, Guests>, ifaces: &mut Cached<Iface>) -> impl Fn(&Key) + use<> {
    let inf = vms.inf.clone();
    let wake = vms.kick_key();
    ifaces.on_change(move |key| inf.lookup(|i, _| i.taps.get(key).for_each(&wake)));
    let inf = vms.inf.clone();
    let wake = vms.kick_key();
    move |key| inf.lookup(|i, _| i.disks.get(key).for_each(&wake))
}

fn source(v: &Volume) -> &str {
    &v.spec.snapshot
}

impl Index<Volume> for Users {
    fn update(&mut self, key: &Key, old: Option<&Volume>, new: Option<&Volume>) {
        self.replace(
            key,
            old.into_iter().map(source),
            new.into_iter().map(source),
        );
    }
}

#[derive(Default)]
pub struct Snapshots {
    pub captures: Users,
    descendants: Users,
    uids: Uids,
}

impl Index<Snapshot> for Snapshots {
    fn update(&mut self, key: &Key, old: Option<&Snapshot>, new: Option<&Snapshot>) {
        self.captures.replace(
            key,
            old.into_iter().map(crate::capture),
            new.into_iter().map(crate::capture),
        );
        self.descendants.replace(
            key,
            old.into_iter().flat_map(crate::bases),
            new.into_iter().flat_map(crate::bases),
        );
        self.uids.update(key, old, new);
    }
}

impl Snapshots {
    // Only completed jobs wake readers; retries wake the waiting job itself.
    fn completed(&self, batch: Batch, mut snapshot: impl FnMut(&Key)) -> Vec<Key> {
        // Children can share several bases that finished in the same burst.
        // Give queued work a head start over a just-finished job that may
        // immediately need another pass. Never reserve capacity for stale UIDs.
        let mut snapshots = HashSet::new();
        let mut wake = |key| {
            if snapshots.insert(key) {
                snapshot(key);
            }
        };
        batch
            .retry
            .iter()
            .filter_map(|uid| self.uids.0.get(uid))
            .for_each(&mut wake);
        let mut done = Vec::new();
        for uid in &batch.done {
            if let Some(key) = self.uids.0.get(uid) {
                wake(key);
                self.descendants.get(key).for_each(&mut wake);
                done.push(key.clone());
            }
        }
        done
    }
}

#[derive(Default)]
pub(crate) struct Batch {
    done: HashSet<String>,
    retry: HashSet<String>,
}

// A stalled mirror, a registry outage and a ring repair must not consume
// each other's last slot. Only a release in the same class retries a waiter.
#[derive(Clone, Copy)]
pub(crate) enum Class {
    Pull,
    Replica,
    Stripe,
}

struct Slots {
    free: usize,
    waiting: HashSet<String>,
}

struct Pending {
    batch: Batch,
    slots: [Slots; 3],
}

/// Notify can coalesce a burst of completions. Keep the affected UIDs until
/// drained, independent of the controller's full-cache resync notification.
pub struct Completions {
    ready: Notify,
    pending: Mutex<Pending>,
}

impl Completions {
    pub fn new(pulls: usize, replicas: usize, stripes: usize) -> Self {
        let slots = [pulls, replicas, stripes].map(|free| Slots {
            free,
            waiting: HashSet::new(),
        });
        Self {
            ready: Notify::new(),
            pending: Mutex::new(Pending {
                batch: Batch::default(),
                slots,
            }),
        }
    }

    // Admission, registration and release use one lock: a completion cannot
    // slip between a failed nonblocking try and registering the retry.
    pub fn try_start(&self, class: Class, uid: &str) -> Result<(), &'static str> {
        let mut pending = self.pending.lock().unwrap();
        let slots = &mut pending.slots[class as usize];
        if slots.free == 0 {
            slots.waiting.insert(uid.to_owned());
            return Err(match class {
                Class::Pull => "waiting for pull slot",
                Class::Replica => "waiting for replica worker",
                Class::Stripe => "waiting for stripe worker",
            });
        }
        slots.free -= 1;
        pending.batch.retry.remove(uid);
        Ok(())
    }

    pub fn finish(&self, class: Class, uid: &str) {
        let mut pending = self.pending.lock().unwrap();
        let Pending { slots, batch } = &mut *pending;
        let slots = &mut slots[class as usize];
        slots.free += 1;
        batch.retry.extend(slots.waiting.drain());
        batch.done.insert(uid.to_owned());
        drop(pending);
        self.ready.notify_one();
    }

    pub(crate) async fn notified(&self) -> Batch {
        self.ready.notified().await;
        std::mem::take(&mut self.pending.lock().unwrap().batch)
    }
}

// A removal carries only the key. Remember the source we last notified,
// starting with what workers could see before consuming their first event.
fn sources<T: Resource>(objects: Vec<Arc<T>>, name: fn(&T) -> &str) -> HashMap<Key, Key> {
    objects
        .into_iter()
        .filter_map(|o| {
            let m = o.meta();
            let source = name(&o);
            (!source.is_empty()).then(|| {
                (
                    (m.namespace.clone(), m.name.clone()),
                    (m.namespace.clone(), source.into()),
                )
            })
        })
        .collect()
}

pub fn storage<F: Fn(&Key) + Send + Sync + 'static>(
    volumes: &mut Cached<Volume, Users>,
    snapshots: &mut Cached<Snapshot, Snapshots>,
    guest: Option<F>,
    jobs: Arc<Completions>,
) -> impl Future<Output = ()> + use<F> {
    let vols = volumes.inf.clone();
    let snaps = snapshots.inf.clone();
    let mut readers = sources(vols.values(), source);
    let snapshot = snapshots.kick_key();
    volumes.on_change(move |key| {
        if let Some(guest) = &guest {
            guest(key);
        }
        crate::wake_sources(
            &mut readers,
            key,
            vols.get(key).as_deref().map_or("", source),
            &snapshot,
        );
        snaps.lookup(|i, _| i.captures.get(key).for_each(&snapshot));
    });
    let vols = volumes.inf.clone();
    let snaps = snapshots.inf.clone();
    let mut captures = sources(snaps.values(), crate::capture);
    let volume = volumes.kick_key();
    let snapshot = snapshots.kick_key();
    snapshots.on_change(move |key| {
        crate::wake_sources(
            &mut captures,
            key,
            snaps.get(key).as_deref().map_or("", crate::capture),
            &volume,
        );
        vols.lookup(|i, _| i.get(key).for_each(&volume));
        snaps.lookup(|i, _| i.descendants.get(key).for_each(&snapshot));
    });
    let vols = volumes.inf.clone();
    let snaps = snapshots.inf.clone();
    let volume = volumes.kick_key();
    let snapshot = snapshots.kick_key();
    async move {
        loop {
            let batch = jobs.notified().await;
            let done = snaps.lookup(|i, _| i.completed(batch, &snapshot));
            vols.lookup(|i, _| {
                for key in done {
                    i.get(&key).for_each(&volume);
                }
            });
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/dependencies.rs"]
mod tests;
