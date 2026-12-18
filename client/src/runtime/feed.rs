//! Cursor fan-out. A feed owns a stream and its destinations, never the objects
//! it has delivered. Only processed events become controller checkpoints.
use super::{Change, Msg, Rotation, unix};
pub(crate) use crate::WatchPosition as Position;
use crate::{Api, Event, IDLE, Object, Scope, WatchStep};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;
use tokio::runtime::Handle;
use tokio::sync::{Semaphore, mpsc};
use tokio::task::AbortHandle;
use tokio::time::sleep;

// Limit concurrent initial index scans across the process. Cursor resumes
// don't hold a permit: they have no closing initial-events bookmark.
static LISTS: Semaphore = Semaphore::const_new(4);

#[derive(Clone, Copy, PartialEq)]
enum Progress {
    New,
    Scanning,
    Resuming(Position),
    Live(Position),
}

type Filter = (Scope, String, String, String, String);
type Destination = (usize, u32, u64);

#[derive(Default)]
pub(crate) struct Feeds(Mutex<HashMap<Filter, Weak<Mutex<Routes>>>>);

#[derive(Default)]
pub(super) struct Routes {
    next: u64,
    streams: HashMap<u64, Stream>,
}

struct Stream {
    task: AbortHandle,
    progress: Progress,
    // Subscribers can join from ahead. Don't skip intervening events for the
    // original subscribers, but a replacement snapshot must cover everyone.
    relist_floor: Option<u64>,
    // Empty UID for a single-space watch. A cell event visits only subscribers
    // of its own tenant; bookmarks and gap notifications reach everyone.
    subscribers: HashMap<Arc<str>, HashMap<u64, Subscriber>>,
}

#[derive(Clone)]
pub(super) struct Subscriber {
    pub dest: Destination,
    pub tx: mpsc::Sender<Msg>,
    pub uid: Arc<str>,
}

pub(super) enum Subscription {
    Private(AbortHandle),
    Shared {
        routes: Arc<Mutex<Routes>>,
        uid: Arc<str>,
        id: u64,
    },
}

impl Drop for Subscription {
    fn drop(&mut self) {
        let (routes, uid, id) = match self {
            Self::Private(task) => return task.abort(),
            Self::Shared { routes, uid, id } => (routes, uid, id),
        };
        routes.lock().unwrap().streams.retain(|_, stream| {
            if let Some(group) = stream.subscribers.get_mut(uid) {
                group.remove(id);
                if group.is_empty() {
                    stream.subscribers.remove(uid);
                }
            }
            if !stream.subscribers.is_empty() {
                return true;
            }
            stream.task.abort();
            false
        });
    }
}

impl Feeds {
    fn routes(&self, api: &Api<Object>, filter: &(String, String)) -> Arc<Mutex<Routes>> {
        let key = (
            api.client.1.clone(),
            api.api_version.clone(),
            api.plural.clone(),
            filter.0.clone(),
            filter.1.clone(),
        );
        let mut feeds = self.0.lock().unwrap();
        if let Some(routes) = feeds.get(&key).and_then(Weak::upgrade) {
            return routes;
        }
        if feeds.len() == feeds.capacity() {
            feeds.retain(|_, f| f.strong_count() > 0)
        }
        let routes = Arc::default();
        feeds.insert(key, Arc::downgrade(&routes));
        routes
    }
}

impl Subscriber {
    pub(super) fn follow(
        self,
        rt: &Handle,
        api: Api<Object>,
        filter: (String, String),
        at: Option<Position>,
        shared: bool,
        resync: Option<u64>,
    ) -> Subscription {
        if !shared {
            let task = rt.spawn(Output::Private(self).watch(api, filter, at, resync));
            return Subscription::Private(task.abort_handle());
        }
        let routes = api.client.0.feeds.routes(&api, &filter);
        let mut state = routes.lock().unwrap();
        state.next += 1;
        let id = state.next;
        let progress = at.map_or(Progress::New, Progress::Resuming);
        // Join under the publication lock. A partial list can't supply its
        // missing prefix, nor can a newer cursor account for an earlier delete.
        let source = state
            .streams
            .iter()
            .find(|(_, s)| {
                s.progress == progress || matches!(s.progress, Progress::Live(p) if Some(p) == at)
            })
            .map_or(id, |(&i, _)| i);
        let stream = state.streams.entry(source).or_insert_with(|| {
            let out = Output::Shared(Shared {
                routes: routes.clone(),
                id,
            });
            let task = rt.spawn(out.watch(api, filter, at, resync));
            Stream {
                task: task.abort_handle(),
                progress,
                relist_floor: None,
                subscribers: HashMap::new(),
            }
        });
        let uid = self.uid.clone();
        stream
            .subscribers
            .entry(uid.clone())
            .or_default()
            .insert(id, self);
        drop(state);
        Subscription::Shared { routes, uid, id }
    }
}

enum Output {
    Private(Subscriber),
    Shared(Shared),
}

struct Shared {
    routes: Arc<Mutex<Routes>>,
    id: u64,
}

impl Shared {
    // Select recipients and move the join point together. Never hold the lock
    // across backpressure; one producer orders each subscriber's messages.
    async fn send(
        &self,
        uid: Option<&str>,
        progress: Option<Progress>,
        message: impl Fn(Destination) -> Msg,
    ) {
        let subscribers: Vec<_> = {
            let mut routes = self.routes.lock().unwrap();
            let Some(stream) = routes.streams.get_mut(&self.id) else {
                return;
            };
            if let Some(p) = progress {
                stream.progress = p
            }
            if let Some(uid) = uid {
                let Some(group) = stream.subscribers.get(uid) else {
                    return;
                };
                group.values().cloned().collect()
            } else {
                stream
                    .subscribers
                    .values()
                    .flat_map(|g| g.values().cloned())
                    .collect()
            }
        };
        for sub in subscribers {
            let _ = sub.tx.send(message(sub.dest)).await;
        }
    }

    // Catch-up streams can converge at a bookmark. Move only onto a stream
    // that hasn't passed us. The worker discards duplicates through its own
    // cursor. This stream has finished delivering before ownership transfers.
    fn join(&self, at: Position) -> bool {
        let mut routes = self.routes.lock().unwrap();
        let other = routes.streams.iter().find_map(|(&id, stream)| {
            let Progress::Live(p) = stream.progress else {
                return None;
            };
            (p.membership == at.membership && (p.rv, id) < (at.rv, self.id)).then_some(id)
        });
        let Some(other) = other else { return false };
        let Some(this) = routes.streams.remove(&self.id) else {
            return true;
        };
        let target = routes.streams.get_mut(&other).unwrap();
        target.relist_floor = target.relist_floor.max(this.relist_floor).max(Some(at.rv));
        for (uid, group) in this.subscribers {
            target.subscribers.entry(uid).or_default().extend(group);
        }
        true
    }
}

impl Output {
    async fn send(
        &self,
        uid: Option<&str>,
        progress: Option<Progress>,
        message: impl Fn(Destination) -> Msg,
    ) {
        match self {
            Self::Private(sub) => {
                if uid.is_none_or(|uid| uid == &*sub.uid) {
                    let _ = sub.tx.send(message(sub.dest)).await;
                }
            }
            Self::Shared(out) => out.send(uid, progress, message).await,
        }
    }

    async fn watch(
        self,
        api: Api<Object>,
        (namespace, selector): (String, String),
        mut at: Option<Position>,
        resync: Option<u64>,
    ) {
        let mut floor = at.map(|p| p.rv);
        let mut retry = false;
        let mut failed = false;
        let cell = matches!(api.client.1, Scope::Cell(_));
        loop {
            let mut permit = if at.is_none() {
                Some(LISTS.acquire().await.unwrap())
            } else {
                None
            };
            let rv = at.map_or_else(String::new, Position::version);
            let mut rotation = Rotation::new(&api.client);
            let result = async {
                let mut stream = api.watch(&namespace, &selector, &rv, true).await?;
                let membership = stream.membership;
                if at.is_some_and(|p| !stream.same_membership(p.membership)) {
                    at = None;
                    retry = true;
                    return Ok(false);
                }
                if std::mem::take(&mut failed) {
                    self.send(None, None, |(w, s, e)| Msg::Watch(w, s, e, None))
                        .await;
                }
                if at.is_none() && retry && resync.is_none() {
                    self.send(None, Some(Progress::Scanning), |(w, s, e)| {
                        Msg::Relist(w, s, e)
                    })
                    .await;
                }
                retry = true;
                let mut minute = None;
                let mut idle = Duration::from_secs(600);
                while let Some((uid, event)) = rotation
                    .next(
                        at.is_some_and(|p| p.resumable(cell)),
                        idle,
                        stream.next_scoped(),
                    )
                    .await?
                {
                    let bookmark = matches!(event, Event::Bookmark(_));
                    if bookmark {
                        idle = IDLE;
                    }
                    let scanning = at.is_none();
                    let replay = match event.step(floor.unwrap_or_default(), scanning)? {
                        WatchStep::Initial(rv) => floor.is_none_or(|n| rv <= n).then_some(rv),
                        WatchStep::Advance(rv) => {
                            drop(permit.take());
                            at = Some(Position { rv, membership });
                            floor = Some(rv);
                            None
                        }
                        WatchStep::CaughtUp => None,
                        _ => continue,
                    };
                    // Coalesce periodic checkpoints across watches. The first
                    // bookmark also makes an idle resume eligible to converge.
                    if bookmark {
                        let now = (unix() / 60.0) as u64;
                        if minute.replace(now) == Some(now) {
                            continue;
                        }
                    }
                    let (meta, exists) = match event {
                        Event::Added(o) | Event::Modified(o) => (o.metadata, Some(true)),
                        Event::Deleted(m) => (m, Some(false)),
                        Event::Bookmark(m) => (m, None),
                    };
                    let change: Option<Change> = exists.map(|present| {
                        (Arc::new(meta), resync.is_none().then_some(present), replay)
                    });
                    let progress = at.map_or(Progress::Scanning, Progress::Live);
                    let checkpoint = at.filter(|_| resync.is_none());
                    self.send(uid.as_deref(), Some(progress), |(w, s, e)| {
                        Msg::Event(w, s, e, change.clone(), checkpoint)
                    })
                    .await;
                    if bookmark
                        && scanning
                        && let Some(id) = resync
                    {
                        self.send(None, None, |(_, s, _)| Msg::Resynced(s, id))
                            .await;
                        return Ok(true);
                    }
                    if bookmark
                        && let Some(position) = at
                        && position.resumable(cell)
                        && let Self::Shared(out) = &self
                        && out.join(position)
                    {
                        return Ok(true);
                    }
                }
                Ok::<_, crate::Error>(false)
            }
            .await;
            drop(permit);
            match result {
                Ok(true) => return,
                Err(e) if e.relist() => {
                    at = None;
                    retry = true;
                }
                Err(e) if !failed => {
                    self.send(None, None, |(w, s, epoch)| {
                        Msg::Watch(w, s, epoch, Some(e.to_string()))
                    })
                    .await;
                    failed = true;
                }
                _ => {}
            }
            at = at.filter(|p| p.resumable(cell));
            // No catch-up stream should converge onto a disconnected watch
            // until the server accepts its cursor again.
            if let Self::Shared(out) = &self
                && let Some(stream) = out.routes.lock().unwrap().streams.get_mut(&out.id)
            {
                stream.progress = at.map_or(Progress::Scanning, Progress::Resuming);
                if at.is_none() {
                    floor = floor.max(stream.relist_floor.take());
                }
            }
            if !rotation.due {
                sleep(Duration::from_secs(1)).await;
            }
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/feed.rs"]
mod tests;
