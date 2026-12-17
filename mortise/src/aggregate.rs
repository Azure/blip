//! One ordered feed per watch and cell. The producer can reconnect from the
//! last enqueued frame; only the consumer can checkpoint an applied cursor.
use serde::{Deserialize, Serialize};
use std::error::Error;
use std::time::Duration;
use tenon_client::runtime::WatchSpec;
use tenon_client::{Api, Client, Event as Frame, Object, WatchPartition};
use tokio::sync::mpsc;
use tokio::time::{sleep, timeout};

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Serialize)]
pub struct Cursor {
    rv: u64,
    // A missing token preserves the floor but cannot authorize a resume.
    membership: Option<u64>,
}

impl Cursor {
    pub fn version(self) -> String {
        self.rv.to_string()
    }

    fn resume(self) -> Option<u64> {
        self.membership.filter(|_| self.rv != 0)
    }
}

#[allow(clippy::large_enum_variant)]
pub enum Event {
    Reset,
    Resume,
    Ready,
    Disconnected,
    Bookmark,
    /// Tenant UID, object, deleted. A deletion may carry only key metadata.
    Change(String, Object, bool),
}

pub type Message = (usize, Cursor, Event);

struct Progress {
    cursor: Cursor,
    scanning: bool,
    ready: bool,
    membership: Option<u64>,
}

impl Progress {
    fn accept(
        &mut self,
        tenant: Option<String>,
        frame: Frame<Object>,
    ) -> Result<Option<Event>, &'static str> {
        let meta = match &frame {
            Frame::Added(o) | Frame::Modified(o) => &o.metadata,
            Frame::Deleted(m) | Frame::Bookmark(m) => m,
        };
        let rv = meta
            .resource_version
            .parse::<u64>()
            .map_err(|_| "invalid watch resource version")?;
        // A scan may contain older rows and catch-up changes. Only its end
        // bookmark orders it. A resume instead sends ordinary bookmarks, and
        // even an unchanged RV certifies that we have caught up.
        if matches!(frame, Frame::Bookmark(_)) {
            if self.scanning && !frame.initial_end() {
                return Ok(None);
            }
            if rv < self.cursor.rv {
                return Err("stale watch bookmark");
            }
            if self.ready && rv == self.cursor.rv {
                return Ok(None);
            }
            self.cursor = Cursor {
                rv,
                membership: self.membership,
            };
            self.scanning = false;
            return Ok(Some(if std::mem::replace(&mut self.ready, true) {
                Event::Bookmark
            } else {
                Event::Ready
            }));
        }
        if meta.name.is_empty() {
            return Err("missing watch object name");
        }
        let tenant = tenant.ok_or("missing watch tenant UID")?;
        if !self.scanning {
            if rv <= self.cursor.rv {
                return Ok(None);
            }
            self.cursor.rv = rv;
        }
        let (object, deleted) = match frame {
            Frame::Bookmark(_) => unreachable!(),
            Frame::Added(o) | Frame::Modified(o) => (o, false),
            Frame::Deleted(metadata) => (
                Object {
                    metadata,
                    ..Object::default()
                },
                true,
            ),
        };
        Ok(Some(Event::Change(tenant, object, deleted)))
    }
}

pub struct Feed {
    pub watch: WatchSpec,
    pub cell: u32,
    pub metadata_only: bool,
    pub partition: Option<WatchPartition>,
    pub cursor: Cursor,
}

impl Feed {
    pub async fn watch(self, client: Client, index: usize, send: mpsc::Sender<Message>) {
        const RETRY: Duration = Duration::from_millis(300);
        let Self {
            watch,
            cell,
            metadata_only,
            partition,
            mut cursor,
        } = self;
        let api = Api::<Object>::new(&client.cell(cell), &watch.api_version, &watch.resource);
        let emit = |cursor, event| send.send((index, cursor, event));
        let follow = async {
            let mut delay = RETRY;
            loop {
                // The same heap consumes this ordered channel across reconnects.
                // Only a new heap needs a journal to supply the initial cursor.
                let resume = cursor.resume();
                let rv = resume.map(|_| cursor.rv.to_string()).unwrap_or_default();
                let mut ready = false;
                let result: Result<(), Box<dyn Error + Send + Sync>> = async {
                    let mut stream = api
                        .watch_partitioned(
                            &watch.namespace,
                            &watch.selector,
                            &rv,
                            metadata_only,
                            partition.as_ref(),
                        )
                        .await?;
                    if resume.is_some() && resume != stream.membership {
                        // A registry change can leave the cell RV unchanged. Do
                        // not consume even one frame from a different inventory.
                        cursor.membership = None;
                        return Ok(());
                    }
                    let scanning = resume.is_none();
                    if scanning {
                        cursor.membership = None;
                    }
                    emit(
                        cursor,
                        if scanning {
                            Event::Reset
                        } else {
                            Event::Resume
                        },
                    )
                    .await?;
                    let mut progress = Progress {
                        cursor,
                        scanning,
                        ready: false,
                        membership: stream.membership,
                    };
                    // Sparse selectors can be silent for minutes during a scan.
                    let mut idle = Duration::from_secs(10 * 60);
                    while let Some((tenant, frame)) = timeout(idle, stream.next_scoped()).await?? {
                        match progress.accept(tenant, frame) {
                            Ok(Some(event)) => {
                                emit(progress.cursor, event).await?;
                                cursor = progress.cursor;
                                ready = progress.ready;
                                if ready {
                                    idle = Duration::from_secs(30);
                                }
                            }
                            Ok(None) => (),
                            Err(e) => {
                                cursor.membership = None;
                                return Err(e.into());
                            }
                        }
                    }
                    Ok(())
                }
                .await;
                if let Err(e) = result {
                    if e.downcast_ref::<tenon_client::Error>()
                        .is_some_and(|e| e.code == 410 || e.reason == "Decode")
                    {
                        cursor.membership = None;
                    }
                    eprintln!("mortise: watch {}, cell {cell}: {e}", watch.name);
                }
                if emit(cursor, Event::Disconnected).await.is_err() {
                    return;
                }
                if ready {
                    delay = RETRY;
                }
                if resume.is_some() && cursor.resume().is_none() {
                    continue;
                }
                sleep(delay).await;
                delay = (delay * 2).min(Duration::from_secs(5));
            }
        };
        tokio::select! {
            _ = send.closed() => {}
            _ = follow => {}
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/aggregate.rs"]
mod tests;
