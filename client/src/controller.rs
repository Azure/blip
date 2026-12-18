//! Controller loops and finalizers.
use crate::election::Membership;
use crate::queue::{Done, WorkQueue};
use crate::runtime::{Effects, Failure, Msg, Program, Runtime, Start, Step};
use crate::transaction::{WatchSpec, key_of, split};
use crate::{
    Api, Client, Election, Error, Index, Informer, Key, MERGE_PATCH, Meta, Resource, Result,
    Transaction,
};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker};
use std::time::Duration;
use tokio::runtime::Handle;
use tokio::sync::{Notify, Semaphore, mpsc, watch};
use tokio::task::JoinSet;
use tokio::time::{Instant, interval_at, sleep_until};

type Changed<'a> = Box<dyn Fn(&Meta, &mut Queue) + Send + Sync + 'a>;

/// Watch metadata and reconcile primary keys in conditional transactions.
/// Without an election this runs locally, with one watch per resource.
pub struct Controller<'a> {
    client: Client,
    single_space: bool,
    watches: Vec<WatchSpec>,
    changed: Vec<Changed<'a>>,
    election: Option<(Membership, String)>,
    workers: usize,
}

impl<'a> Controller<'a> {
    /// Every primary change, including deletion, queues its key.
    pub fn new<T>(primary: &Api<T>) -> Self {
        Self {
            client: primary.client.clone(),
            single_space: !matches!(
                primary.client.1,
                crate::Scope::Cell(_) | crate::Scope::Fleet
            ),
            watches: vec![WatchSpec::new(&primary.api_version, &primary.plural)],
            changed: Vec::new(),
            election: None,
            workers: 128,
        }
    }

    /// Map secondary changes (including replay and deletion) to primary keys.
    pub fn watch<T>(
        mut self,
        api: &Api<T>,
        changed: impl Fn(&Meta, &mut Queue) + Send + Sync + 'a,
    ) -> Self {
        self.single_space &= self.client.same_space(&api.client);
        let mut w = WatchSpec::new(&api.api_version, &api.plural);
        // Checkpoints need distinct names even for two selectors on the same resource.
        w.name = format!("{}:{}", self.watches.len(), w.resource);
        self.watches.push(w);
        self.changed.push(Box::new(changed));
        self
    }

    /// Filter the most recently added watch. This does not filter transaction reads.
    pub fn selector(mut self, selector: &str) -> Self {
        self.watches.last_mut().unwrap().selector = selector.into();
        self
    }

    /// Watch the entire resource on each held shard. On the primary, run the
    /// whole controller once, on the holder of its home shard.
    pub fn all(mut self) -> Self {
        self.watches.last_mut().unwrap().scope = "all".into();
        self
    }

    /// Split the work across the election group. Use a unique, stable name per
    /// controller; change it to force a fresh replay after a logic change.
    pub fn distributed(mut self, election: &Election, name: &str) -> Self {
        self.election = Some((election.membership(), name.into()));
        self
    }

    /// Maximum number of keys being reconciled at once (default 128).
    pub fn workers(mut self, workers: usize) -> Self {
        self.workers = workers;
        self
    }

    /// Run until cancelled or the election stops. Commit on success. On failure,
    /// discard writes and retry. Queue requests survive either outcome.
    pub async fn run(
        self,
        reconcile: impl AsyncFn(Key, &mut Transaction, &mut Queue) -> Result<()>,
    ) -> Result<()> {
        if !self.single_space {
            return Err(Error::new(
                "Controller",
                "transactional watches require one client and space",
            ));
        }
        if self.workers == 0 || self.workers > Semaphore::MAX_PERMITS.min(u32::MAX as usize) {
            return Err(Error::new("Controller", "invalid worker count"));
        }
        let mut watches = self.watches;
        // A local controller always holds its one home shard. Keep the sender
        // alive until the runtime exits, just as an election would.
        let _local;
        let (membership, name) = match self.election {
            Some((_, name)) if name.is_empty() => {
                return Err(Error::new("Controller", "empty controller name"));
            }
            Some(group) => group,
            None => {
                watches[0].scope = "all".into();
                let (tx, held) = watch::channel(u64::MAX);
                _local = tx;
                let local = Membership {
                    held,
                    states: None,
                    writes: Arc::new(Semaphore::new(self.workers)),
                };
                (local, watches[0].name.clone())
            }
        };
        let runtime = Runtime {
            name,
            home_shard: None,
            membership,
            spec: serde_json::to_string(&watches).expect("watch specs"),
            watches,
            group: u64::MAX,
            reconciles: Arc::new(Semaphore::new(self.workers)),
            share: self.workers,
            rt: Handle::current(),
        };
        let sharded = runtime.watches[0].scope != "all";
        let start = |key, mut tx: Transaction, mut q: Queue| {
            let f = &reconcile;
            async move {
                f(key, &mut tx, &mut q).await?;
                Ok(tx)
            }
        };
        let native = Native {
            start,
            changed: self.changed,
            sharded,
            events: Batch::default(),
        };
        runtime.run(self.client, native).await;
        Ok(())
    }
}

/// Schedule primary keys in the current shard. Repeated requests coalesce;
/// the earliest deadline wins, subject to failure backoff.
pub struct Queue {
    shard: Option<u32>,
    batch: Batch,
}

impl Queue {
    /// None for a local or singleton controller.
    pub fn shard(&self) -> Option<u32> {
        self.shard
    }

    pub fn push(&mut self, key: Key) {
        self.after(key, Duration::ZERO)
    }

    pub fn after(&mut self, key: Key, delay: Duration) {
        let at = Instant::now() + delay;
        self.batch
            .0
            .lock()
            .unwrap()
            .effects
            .queued
            .push((key_of(&key.0, &key.1), at));
    }

    /// Replay the primary watch for this shard. Concurrent requests coalesce.
    pub fn resync(&mut self) {
        self.batch.0.lock().unwrap().effects.resync = true;
    }
}

// A native reconcile is polled in the same turn as its peers. Each has one
// read slot (reads borrow the transaction mutably), drained at the end of the
// turn. No timer, background task or per-read channel is needed for batching.
#[derive(Default, Clone)]
pub(crate) struct Batch(Arc<Mutex<Slot>>);

#[derive(Default)]
struct Slot {
    effects: Effects,
    request: Option<Vec<Value>>,
    reply: Option<Result<Vec<Value>>>,
    waker: Option<Waker>,
}

impl Batch {
    pub(crate) fn read(&self, items: Vec<Value>) -> impl Future<Output = Result<Vec<Value>>> + '_ {
        Reading {
            batch: self,
            items: Some(items),
        }
    }
}

struct Reading<'a> {
    batch: &'a Batch,
    items: Option<Vec<Value>>,
}

impl Future for Reading<'_> {
    type Output = Result<Vec<Value>>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut slot = self.batch.0.lock().unwrap();
        if let Some(items) = self.items.take() {
            slot.request = Some(items);
        }
        if let Some(rows) = slot.reply.take() {
            return Poll::Ready(rows);
        }
        slot.waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl Drop for Reading<'_> {
    fn drop(&mut self) {
        // A select! or timeout may cancel a read, even before the batch goes out.
        let mut slot = self.batch.0.lock().unwrap();
        slot.request = None;
        slot.reply = None;
        slot.waker = None;
    }
}

struct Native<'a, F> {
    start: F,
    changed: Vec<Changed<'a>>,
    sharded: bool,
    events: Batch,
}

struct Job<F> {
    future: Pin<Box<F>>,
    batch: Batch,
    waker: Waker,
}

// Only non-transaction awaits need to wake the loop. Stale wakes (including
// those from a shard we lost) are rejected using the run id.
struct Resume(mpsc::UnboundedSender<Msg>, String, u64);

impl Wake for Resume {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref()
    }
    fn wake_by_ref(self: &Arc<Self>) {
        let _ = self.0.send(Msg::Wake(self.1.clone(), self.2));
    }
}

impl Start<'_> {
    /// Resume this job after non-transaction I/O. A wake after cancellation is ignored.
    pub fn waker(&self) -> Waker {
        Arc::new(Resume(self.sender.clone(), self.key.into(), self.id)).into()
    }
}

impl<F, Fut> Program for Native<'_, F>
where
    F: Fn(Key, Transaction, Queue) -> Fut,
    Fut: Future<Output = Result<Transaction>>,
{
    type Job = Job<Fut>;

    fn start(&mut self, start: Start<'_>) -> Result<Self::Job, String> {
        let waker = start.waker();
        let batch = Batch::default();
        let mut tx = start.transaction;
        tx.batch = Some(batch.clone());
        let q = Queue {
            shard: tx.shard,
            batch: batch.clone(),
        };
        let future = Box::pin((self.start)(split(start.key), tx, q));
        Ok(Job {
            future,
            batch,
            waker,
        })
    }

    fn resume(
        &mut self,
        job: &mut Self::Job,
        reply: Option<Result<&mut [Value]>>,
        effects: &mut Effects,
    ) -> Result<Step, Failure> {
        if let Some(reply) = reply {
            let mut slot = job.batch.0.lock().unwrap();
            slot.reply = Some(reply.map(|rows| rows.iter_mut().map(Value::take).collect()));
            let waker = slot.waker.take();
            drop(slot);
            if let Some(w) = waker.filter(|w| !w.will_wake(&job.waker)) {
                w.wake();
            }
        }
        let poll = job
            .future
            .as_mut()
            .poll(&mut Context::from_waker(&job.waker));
        let mut slot = job.batch.0.lock().unwrap();
        *effects = std::mem::take(&mut slot.effects);
        match poll {
            Poll::Pending => Ok(match slot.request.take() {
                Some(items) => Step::Read(items),
                None if slot.waker.is_some() => Step::Reading,
                None => Step::Pending,
            }),
            Poll::Ready(Ok(tx)) => Ok(Step::Commit(Box::new(tx))),
            Poll::Ready(Err(e)) => Err(e.into()),
        }
    }

    fn changed(
        &mut self,
        w: usize,
        s: u32,
        meta: &Meta,
        _exists: Option<bool>,
        effects: &mut Effects,
    ) -> Result<(), String> {
        if w > 0 {
            let mut q = Queue {
                shard: self.sharded.then_some(s),
                batch: self.events.clone(),
            };
            self.changed[w - 1](meta, &mut q);
            *effects = std::mem::take(&mut self.events.0.lock().unwrap().effects);
        }
        Ok(())
    }
}

type OnChange = Box<dyn FnMut(&Key) + Send + Sync>;

/// A full-object watch for reconciling external state. The cache starts filling immediately.
pub struct Cached<T: Resource, I = ()> {
    pub inf: Arc<Informer<T, I>>,
    pub kick: Arc<Notify>,
    rx: mpsc::UnboundedReceiver<Key>,
    on_change: Option<OnChange>,
    targeted: (mpsc::UnboundedSender<Key>, mpsc::UnboundedReceiver<Key>),
}

impl Controller<'_> {
    /// Watch matching objects across all namespaces, before starting any workers.
    pub fn cached<T: Resource>(api: &Api<T>, selector: &str) -> Cached<T> {
        Self::indexed(api, selector, ())
    }

    /// Start a cached controller with an initially empty secondary index.
    pub fn indexed<T: Resource, I: Index<T>>(
        api: &Api<T>,
        selector: &str,
        index: I,
    ) -> Cached<T, I> {
        let (tx, rx) = mpsc::unbounded_channel();
        let inf = Informer::indexed(api.clone(), "", selector, tx, index);
        Cached::new(inf, rx)
    }
}

impl<T: Resource, I: Index<T>> Cached<T, I> {
    fn new(inf: Arc<Informer<T, I>>, rx: mpsc::UnboundedReceiver<Key>) -> Self {
        Self {
            inf,
            kick: Arc::default(),
            rx,
            on_change: None,
            targeted: mpsc::unbounded_channel(),
        }
    }

    /// Forward each watch event (including removal) to a keyed dependent.
    pub fn on_change(&mut self, f: impl FnMut(&Key) + Send + Sync + 'static) {
        self.on_change = Some(Box::new(f));
    }

    /// Queue a known key without scanning the cache. Workers look up the
    /// current object when they take the key, just as for a watch event.
    pub fn kick_key(&self) -> impl Fn(&Key) + use<T, I> {
        let tx = self.targeted.0.clone();
        move |key| {
            let _ = tx.send(key.clone());
        }
    }

    /// Queue only objects referencing a changed dependency. Match against the current
    /// cache: if a new reference arrives after this scan, its own watch event queues it.
    /// The predicate runs under the cache read lock and must not access the cache.
    pub fn kick_matching(&self, matches: fn(&T, &Key) -> bool) -> impl Fn(&Key) + use<T, I> {
        let inf = self.inf.clone();
        let kick = self.kick_key();
        move |dependency| {
            for (key, (_, obj)) in &inf.cache.read().unwrap().objects {
                if matches(obj, dependency) {
                    kick(key);
                }
            }
        }
    }

    /// Reconcile the latest cached value, at most once concurrently per key. Only watch
    /// events (including removals) wake dependents, so cycles of kicks terminate.
    pub async fn run<F, Fut>(
        self,
        workers: usize,
        resync: Duration,
        dependents: Vec<Arc<Notify>>,
        reconcile: F,
    ) where
        F: Fn(Arc<T>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        self.run_finalizing(workers, resync, dependents, move |obj| {
            let f = reconcile(obj);
            async move {
                f.await;
                false
            }
        })
        .await
    }

    /// Like [`Self::run`], but return true after successfully releasing a finalizer.
    /// Ignore further kicks for that exact UID and version while the watch catches up.
    pub async fn run_finalizing<F, Fut>(
        mut self,
        workers: usize,
        resync: Duration,
        dependents: Vec<Arc<Notify>>,
        reconcile: F,
    ) where
        F: Fn(Arc<T>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = bool> + Send + 'static,
    {
        assert!(workers > 0);
        self.inf.synced().await;
        let mut queue = WorkQueue::default();
        let mut runs = JoinSet::new();
        let mut released = HashMap::<String, (String, String)>::new();
        // The initial watch-list already queues every matching key. An immediate
        // tick could run the same stale object again before our patch arrives.
        let mut tick = interval_at(Instant::now() + resync, resync);
        loop {
            while runs.len() < workers {
                let Some((key, ..)) = queue.pop() else { break };
                let obj = self.inf.get(&split(&key));
                // Changes and removals queue the key even during a run, so this
                // also retires a release whose watch event beat the patch reply.
                if let Some((uid, rv)) = released.get(&key) {
                    if obj
                        .as_ref()
                        .is_some_and(|o| o.meta().uid == *uid && o.meta().resource_version == *rv)
                    {
                        queue.finish(&key, &Done::Ok);
                        continue;
                    }
                    released.remove(&key);
                }
                if let Some(obj) = obj {
                    let m = obj.meta();
                    let deleting = (!m.deletion_timestamp.is_empty()
                        && !m.uid.is_empty()
                        && !m.resource_version.is_empty())
                    .then(|| (m.uid.clone(), m.resource_version.clone()));
                    let f = reconcile(obj);
                    runs.spawn(async move {
                        let release = if f.await { deleting } else { None };
                        (key, release)
                    });
                } else {
                    queue.finish(&key, &Done::Ok);
                }
            }
            let next = queue.next();
            let keys = tokio::select! {
                k = self.rx.recv() => {
                    let Some(k) = k else { return };
                    if let Some(f) = &mut self.on_change { f(&k); }
                    for d in &dependents { d.notify_one(); }
                    vec![k]
                }
                Some(k) = self.targeted.1.recv() => vec![k],
                Some(result) = runs.join_next(), if !runs.is_empty() => {
                    let (key, release) = result.expect("reconcile task");
                    queue.finish(&key, &Done::Ok);
                    if let Some(version) = release {
                        released.insert(key, version);
                    }
                    continue;
                }
                _ = sleep_until(next.unwrap_or_else(Instant::now)), if runs.len() < workers && next.is_some() => continue,
                _ = tick.tick() => self.inf.keys(),
                _ = self.kick.notified() => self.inf.keys(),
            };
            let now = Instant::now();
            for (ns, name) in keys {
                queue.push(&key_of(&ns, &name), 0, now, None);
            }
        }
    }
}

/// What to do with an object guarded by a finalizer.
#[derive(Debug, PartialEq)]
pub enum Finalizer {
    /// Wait for the watch, or the object is deleting without our finalizer.
    Pending,
    Live,
    Deleting,
}

/// Acquire the finalizer before doing external work. Wait for the updated object to
/// arrive on the watch; always guard changes to the finalizer list by resource version.
pub async fn finalizer<T: Resource>(api: &Api<T>, obj: &T, name: &str) -> Result<Finalizer> {
    let m = obj.meta();
    let ours = m.finalizers.iter().any(|f| f == name);
    if !m.deletion_timestamp.is_empty() {
        return Ok(if ours {
            Finalizer::Deleting
        } else {
            Finalizer::Pending
        });
    }
    if ours {
        return Ok(Finalizer::Live);
    }
    let mut fs = m.finalizers.clone();
    fs.push(name.into());
    set_finalizers(api, obj, fs).await?;
    Ok(Finalizer::Pending)
}

/// Release our finalizer after cleanup succeeds.
pub async fn remove_finalizer<T: Resource>(api: &Api<T>, obj: &T, name: &str) -> Result<()> {
    let mut fs = obj.meta().finalizers.clone();
    fs.retain(|f| f != name);
    if fs.len() == obj.meta().finalizers.len() {
        return Ok(());
    }
    set_finalizers(api, obj, fs).await
}

async fn set_finalizers<T: Resource>(api: &Api<T>, obj: &T, fs: Vec<String>) -> Result<()> {
    let m = obj.meta();
    let p = json!({"metadata": {"finalizers": fs, "resourceVersion": m.resource_version}});
    api.patch(&m.namespace, &m.name, MERGE_PATCH, &p)
        .await
        .map(drop)
}

#[cfg(test)]
#[path = "../tests/unit/controller.rs"]
mod tests;
