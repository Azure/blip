//! One ordered feed per watch and cell. The producer can reconnect from the
//! last enqueued frame; only the consumer can checkpoint an applied cursor.
use std::error::Error;
use std::time::Duration;
pub use tenon_client::WatchPosition as Cursor;
use tenon_client::runtime::WatchSpec;
use tenon_client::{Api, Client, Event as Frame, Object, WatchPartition, WatchStep};
use tokio::sync::mpsc;
use tokio::time::{sleep, timeout};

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
    ) -> Result<Option<Event>, Box<dyn Error + Send + Sync>> {
        let rv = match frame.step(self.cursor.rv, self.scanning)? {
            WatchStep::Initial(_) => self.cursor.rv,
            WatchStep::Advance(rv) => rv,
            WatchStep::CaughtUp if !self.ready => self.cursor.rv,
            WatchStep::StaleBookmark => return Err("stale watch bookmark".into()),
            _ => return Ok(None),
        };
        if matches!(frame, Frame::Bookmark(_)) {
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
        let tenant = tenant.ok_or("missing watch tenant UID")?;
        self.cursor.rv = rv;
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
                let resume = cursor.resumable(true);
                let rv = if resume {
                    cursor.version()
                } else {
                    String::new()
                };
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
                    if resume && !stream.same_membership(cursor.membership) {
                        cursor.membership = None;
                        return Ok(());
                    }
                    if !resume {
                        cursor.membership = None;
                    }
                    emit(cursor, if resume { Event::Resume } else { Event::Reset }).await?;
                    let mut progress = Progress {
                        cursor,
                        scanning: !resume,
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
                                return Err(e);
                            }
                        }
                    }
                    Ok(())
                }
                .await;
                if let Err(e) = result {
                    if e.downcast_ref::<tenon_client::Error>()
                        .is_some_and(tenon_client::Error::relist)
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
                if resume && !cursor.resumable(true) {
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
