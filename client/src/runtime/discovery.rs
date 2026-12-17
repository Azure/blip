//! Cluster-scoped control-plane membership. Only the caller's projection is
//! staged during discovery; live updates need no second copy of the members.
use super::Rotation;
use crate::{Api, BACKOFF, Event, IDLE, Resource};
use std::collections::HashMap;
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::time::sleep;

pub enum Discovery<T> {
    Replace(HashMap<String, T>),
    Change(String, Option<T>),
    Bookmark,
}

impl<T> Discovery<T> {
    pub(crate) fn apply(self, members: &mut HashMap<String, T>) {
        match self {
            Self::Replace(fresh) => *members = fresh,
            Self::Change(name, Some(member)) => {
                members.insert(name, member);
            }
            Self::Change(name, None) => {
                members.remove(&name);
            }
            Self::Bookmark => {}
        }
    }
}

/// A process starts with no members. Publish each scan atomically at its
/// closing bookmark, including catch-up deletes. After that, resume from the
/// last delivered revision until Tenon expires it. Dropping the receiver stops I/O.
pub fn discover<T: Resource, U: Send + 'static>(
    api: Api<T>,
    selector: String,
    project: impl Fn(T) -> Option<U> + Send + Sync + 'static,
) -> mpsc::Receiver<(u64, Discovery<U>)> {
    let (tx, rx) = mpsc::channel(16);
    tokio::spawn(async move {
        let follow = async {
            let mut at = 0;
            let mut resume = false;
            loop {
                let mut fresh = (!resume).then(HashMap::new);
                let mut idle = Duration::from_secs(600);
                let mut rotation = Rotation::new(&api.client);
                let result = async {
                    let rv = if resume {
                        at.to_string()
                    } else {
                        String::new()
                    };
                    let mut stream = api.watch("", &selector, &rv, false).await?;
                    while let Some(event) = rotation.next(resume, idle, stream.next()).await? {
                        let end = event.initial_end();
                        let Ok(version) = event.meta().resource_version.parse::<u64>() else {
                            break;
                        };
                        if fresh.is_none() && version <= at {
                            continue;
                        }
                        if end && version < at {
                            break;
                        }
                        let update = match event {
                            Event::Added(o) | Event::Modified(o) => {
                                Discovery::Change(o.meta().name.clone(), project(o))
                            }
                            Event::Deleted(m) => Discovery::Change(m.name, None),
                            Event::Bookmark(_) => {
                                idle = IDLE;
                                Discovery::Bookmark
                            }
                        };
                        let update = if let Some(scan) = &mut fresh {
                            update.apply(scan);
                            if !end {
                                continue;
                            }
                            Discovery::Replace(fresh.take().unwrap())
                        } else {
                            update
                        };
                        if tx.send((version, update)).await.is_err() {
                            break;
                        }
                        at = version;
                        resume = version != 0;
                    }
                    Ok::<(), crate::Error>(())
                }
                .await;
                if let Err(e) = result {
                    eprintln!("tenon-client: discover {}: {e}", api.plural);
                    if e.code == 410 || e.reason == "Decode" {
                        resume = false;
                    }
                }
                if !rotation.due {
                    sleep(BACKOFF).await;
                }
            }
        };
        tokio::select! { _ = follow => {}, _ = tx.closed() => {} }
    });
    rx
}
