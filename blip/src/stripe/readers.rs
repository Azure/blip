//! A slow NVMe call can outlive both its request and the job. Readers only
//! own private staging files. Writers never join them or wait on an I/O lock.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, Weak, mpsc};
use std::thread;

use super::{COPY_WORKERS, MAX_JOBS, Reply, io};

// Leave room for every writer to fail over from a blocked primary. Cap
// orphaned readers across repeated retries as well as workers per job.
pub(super) const MAX_READERS: usize = 2 * COPY_WORKERS;
static THREADS: tokio::sync::Semaphore =
    tokio::sync::Semaphore::const_new((MAX_JOBS + 1) * MAX_READERS);

type Work = Weak<Mutex<Queue>>;

pub(super) struct Readers {
    send: mpsc::SyncSender<Work>,
    work: Arc<Mutex<mpsc::Receiver<Work>>>,
    started: Mutex<usize>,
}

impl Readers {
    pub(super) fn new() -> Arc<Self> {
        let (send, work) = mpsc::sync_channel(MAX_READERS);
        Arc::new(Self {
            send,
            work: Arc::new(Mutex::new(work)),
            started: Mutex::new(0),
        })
    }

    pub(super) fn peer(
        self: &Arc<Self>,
        owner: Arc<()>,
        read: impl FnMut(usize, Reply) + Send + 'static,
    ) -> Peer {
        Peer {
            _owner: owner,
            readers: self.clone(),
            queue: Arc::new(Mutex::new(Queue {
                read: Some(Box::new(read)),
                pending: VecDeque::new(),
                started: false,
            })),
        }
    }

    // Grow only on the first request to a new peer. A seed needs one
    // thread, repair at most two, and hydration never scales past the cap.
    fn grow(&self) -> Result<(), String> {
        let mut started = self.started.lock().unwrap();
        if *started == MAX_READERS {
            return Ok(());
        }
        let slot = match THREADS.try_acquire() {
            Ok(slot) => slot,
            Err(_) if *started != 0 => return Ok(()), // reuse this job's workers
            Err(_) => return Err("stripe reader limit reached".into()),
        };
        let work = self.work.clone();
        thread::Builder::new()
            .spawn(move || {
                let _slot = slot;
                loop {
                    let next = work.lock().unwrap().recv();
                    let Ok(queue) = next else { break };
                    if let Some(queue) = queue.upgrade() {
                        Queue::drain(&queue);
                    }
                }
            })
            .map_err(io)?;
        *started += 1;
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn count(&self) -> usize {
        *self.started.lock().unwrap()
    }
}

pub(super) struct Peer {
    // A detached reader must not retain its own NVMe generation, or keep
    // another peer's registration alive while it initializes its own.
    _owner: Arc<()>,
    readers: Arc<Readers>,
    queue: Arc<Mutex<Queue>>,
}

// One reader owns this peer's connection and map. A stalled peer occupies
// at most one worker, even if every writer is waiting for a different chunk.
struct Queue {
    read: Option<Box<dyn FnMut(usize, Reply) + Send>>,
    pending: VecDeque<(usize, Reply)>,
    started: bool,
}

impl Peer {
    pub(super) fn request(&self, chunk: usize, reply: Reply) -> Result<(), String> {
        let mut q = self.queue.lock().unwrap();
        if !q.started {
            self.readers.grow()?;
            q.started = true;
        }
        if q.pending.len() == COPY_WORKERS {
            q.pending.retain(|(_, r)| !r.expired());
            if q.pending.len() == COPY_WORKERS {
                return Err("stripe peer queue full".into());
            }
        }
        if q.read.is_some() && q.pending.is_empty() {
            self.readers
                .send
                .try_send(Arc::downgrade(&self.queue))
                .map_err(|_| "stripe reader queue full")?;
        }
        q.pending.push_back((chunk, reply));
        Ok(())
    }
}

impl Queue {
    fn drain(queue: &Mutex<Self>) {
        let mut q = queue.lock().unwrap();
        let mut read = q.read.take().unwrap();
        while let Some((chunk, reply)) = q.pending.pop_front() {
            drop(q);
            read(chunk, reply);
            q = queue.lock().unwrap();
        }
        q.read = Some(read);
    }
}
