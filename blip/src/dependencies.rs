//! Local watch routing only. Reconciliation and teardown still consult the
//! informers and live devices: a queued change can be ahead of these indexes.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex};

use tenon_client::{Cached, Key};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};

use crate::iface::Iface;
use crate::snapshot::Snapshot;
use crate::vm::Vm;
use crate::volume::Volume;

#[derive(Default)]
struct Users(HashMap<Key, BTreeSet<Key>>);

impl Users {
    fn add(&mut self, source: &Key, user: &Key) {
        self.0
            .entry(source.clone())
            .or_default()
            .insert(user.clone());
    }

    fn remove(&mut self, source: &Key, user: &Key) {
        if let Some(users) = self.0.get_mut(source) {
            users.remove(user);
            if users.is_empty() {
                self.0.remove(source);
            }
        }
    }

    fn get(&self, key: &Key) -> impl Iterator<Item = &Key> {
        self.0.get(key).into_iter().flatten()
    }
}

// Retain the forward edges too: removals carry only the object's key.
#[derive(Default)]
struct References {
    sources: HashMap<Key, Vec<Key>>,
    users: Users,
}

impl References {
    fn replace<'a>(&mut self, key: &Key, names: impl Iterator<Item = &'a str>) {
        let next: Vec<_> = names
            .filter(|s| !s.is_empty())
            .map(|s| (key.0.clone(), s.to_owned()))
            .collect();
        if self.sources.get(key) == Some(&next) {
            return;
        }
        if let Some(old) = self.sources.remove(key) {
            for source in old {
                self.users.remove(&source, key);
            }
        }
        if !next.is_empty() {
            for source in &next {
                self.users.add(source, key);
            }
            self.sources.insert(key.clone(), next);
        }
    }
}

#[derive(Default)]
struct Guests {
    disks: References,
    taps: References,
}

impl Guests {
    fn update(&mut self, key: &Key, vm: Option<&Vm>) {
        self.disks
            .replace(key, vm.into_iter().flat_map(Vm::volumes));
        self.taps
            .replace(key, vm.into_iter().flat_map(Vm::interfaces));
    }
}

/// Install before any workers run. Seeding from the synced view leaves the
/// initial watch events queued, including changes arriving during the seed.
pub fn compute(vms: &mut Cached<Vm>, ifaces: &mut Cached<Iface>) -> impl Fn(&Key) + use<> {
    let mut guests = Guests::default();
    let inf = vms.inf.clone();
    for key in inf.keys() {
        guests.update(&key, inf.get(&key).as_deref());
    }
    let guests = Arc::new(Mutex::new(guests));
    let index = guests.clone();
    vms.on_change(move |key| {
        index.lock().unwrap().update(key, inf.get(key).as_deref());
    });
    let index = guests.clone();
    let inf = vms.inf.clone();
    let wake = vms.kick_key();
    ifaces.on_change(move |key| {
        for vm in index.lock().unwrap().taps.users.get(key) {
            if inf.get(vm).is_some_and(|v| v.uses_interface(key)) {
                wake(vm);
            }
        }
    });
    let inf = vms.inf.clone();
    let wake = vms.kick_key();
    move |key| {
        for vm in guests.lock().unwrap().disks.users.get(key) {
            if inf.get(vm).is_some_and(|v| v.uses_volume(key)) {
                wake(vm);
            }
        }
    }
}

// Volumes reading a Snapshot and Snapshots capturing a Volume each have a
// single source. Both the current and the released source must see changes.
#[derive(Default)]
struct Sources {
    current: HashMap<Key, Key>,
    users: Users,
}

impl Sources {
    fn update(&mut self, key: &Key, name: &str, mut wake: impl FnMut(&Key)) {
        crate::wake_sources(&mut self.current, key, name, |source| {
            if source.1 == name {
                self.users.add(source, key);
            } else {
                self.users.remove(source, key);
            }
            wake(source);
        });
    }
}

#[derive(Default)]
struct Storage {
    readers: Sources,
    captures: Sources,
    descendants: References,
    // Stripe workers identify the Snapshot by UID. Never attribute an old
    // completion to a replacement that happens to have the same name.
    uids: HashMap<Key, String>,
    keys: HashMap<String, Key>,
}

impl Storage {
    fn volume(&mut self, key: &Key, volume: Option<&Volume>, mut wake: impl FnMut(&Key)) {
        self.readers
            .update(key, volume.map_or("", |v| &v.spec.snapshot), &mut wake);
        self.captures.users.get(key).for_each(wake);
    }

    fn snapshot(
        &mut self,
        key: &Key,
        snapshot: Option<&Snapshot>,
        mut volume: impl FnMut(&Key),
        child: impl FnMut(&Key),
    ) {
        self.captures
            .update(key, snapshot.map_or("", crate::capture), &mut volume);
        self.descendants
            .replace(key, snapshot.into_iter().flat_map(crate::bases));
        let uid = snapshot.map(|s| &s.metadata.uid);
        if self.uids.get(key) != uid {
            if let Some(old) = self.uids.remove(key) {
                self.keys.remove(&old);
            }
            if let Some(uid) = uid {
                self.uids.insert(key.clone(), uid.clone());
                self.keys.insert(uid.clone(), key.clone());
            }
        }
        self.readers.users.get(key).for_each(volume);
        self.descendants.users.get(key).for_each(child);
    }

    fn completed(&self, batch: Batch, mut volume: impl FnMut(&Key), snapshot: impl FnMut(&Key)) {
        // Children can share several bases that finished in the same burst.
        let mut snapshots = HashSet::new();
        for uid in &batch.done {
            if let Some(key) = self.keys.get(uid) {
                snapshots.insert(key);
                snapshots.extend(self.descendants.users.get(key));
                self.readers.users.get(key).for_each(&mut volume);
            }
        }
        snapshots.extend(batch.retry.iter().filter_map(|uid| self.keys.get(uid)));
        snapshots.into_iter().for_each(snapshot);
    }
}

#[derive(Default)]
pub(crate) struct Batch {
    done: HashSet<String>,
    retry: HashSet<String>,
}

#[derive(Default)]
struct Pending {
    done: HashSet<String>,
    waiting: HashSet<String>,
    released: bool,
}

/// Notify can coalesce a burst of completions. Keep the affected UIDs until
/// drained, independent of the controller's full-cache resync notification.
#[derive(Default)]
pub struct Completions {
    ready: Notify,
    pending: Mutex<Pending>,
}

impl Completions {
    pub fn try_pull(
        &self,
        slots: &Arc<Semaphore>,
        uid: &str,
    ) -> Result<OwnedSemaphorePermit, &'static str> {
        // Serialize the failed try and registration with the worker's wake.
        let mut pending = self.pending.lock().unwrap();
        let slot = slots.clone().try_acquire_owned().map_err(|_| {
            pending.waiting.insert(uid.to_owned());
            "waiting for pull slot"
        })?;
        pending.waiting.remove(uid);
        Ok(slot)
    }

    pub fn finish(&self, uid: &str, pull: bool) {
        let mut pending = self.pending.lock().unwrap();
        pending.done.insert(uid.to_owned());
        pending.released |= pull;
        drop(pending);
        self.ready.notify_one();
    }

    pub(crate) async fn notified(&self) -> Batch {
        self.ready.notified().await;
        let mut pending = self.pending.lock().unwrap();
        Batch {
            done: std::mem::take(&mut pending.done),
            retry: if std::mem::take(&mut pending.released) {
                std::mem::take(&mut pending.waiting)
            } else {
                HashSet::new()
            },
        }
    }
}

pub fn storage<F: Fn(&Key) + Send + Sync + 'static>(
    volumes: &mut Cached<Volume>,
    snapshots: &mut Cached<Snapshot>,
    guest: Option<F>,
    jobs: Arc<Completions>,
) -> impl Future<Output = ()> + use<F> {
    let mut storage = Storage::default();
    let vols = volumes.inf.clone();
    let snaps = snapshots.inf.clone();
    for key in vols.keys() {
        storage.volume(&key, vols.get(&key).as_deref(), |_| {});
    }
    for key in snaps.keys() {
        storage.snapshot(&key, snaps.get(&key).as_deref(), |_| {}, |_| {});
    }
    let storage = Arc::new(Mutex::new(storage));
    let index = storage.clone();
    let snapshot = snapshots.kick_key();
    volumes.on_change(move |key| {
        if let Some(guest) = &guest {
            guest(key);
        }
        let volume = vols.get(key);
        index
            .lock()
            .unwrap()
            .volume(key, volume.as_deref(), &snapshot);
    });
    let index = storage.clone();
    let volume = volumes.kick_key();
    let snapshot = snapshots.kick_key();
    snapshots.on_change(move |key| {
        let updated = snaps.get(key);
        index
            .lock()
            .unwrap()
            .snapshot(key, updated.as_deref(), &volume, &snapshot);
    });
    let volume = volumes.kick_key();
    let snapshot = snapshots.kick_key();
    async move {
        loop {
            let batch = jobs.notified().await;
            storage.lock().unwrap().completed(batch, &volume, &snapshot);
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/dependencies.rs"]
mod tests;
