//! A platform-only TenonStream per elected controller (per listener replica
//! for serving controllers). Each cut contains the applied cursors and coalesced
//! changes to unfinished work and the script's projection. Periodic full cuts
//! bound recovery; a tail CAS fences a late append from the previous run.
use crate::aggregate::Cursor;
use mlua::{Error, Result};
use ring::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, HashMap};
use tenon_client::runtime::Lease;
use tenon_client::stream::{Append, Read, Record};
use tenon_client::{Api, Client, Key, Object};

const LABEL: &str = "mortise.tenon.io/checkpoint";
const CHUNK: usize = 16 << 20;
const MAX_CUT: usize = 96 << 20;
const RETAIN: usize = 256 << 20;

pub type Rows = BTreeMap<String, Option<String>>;
pub type WorkEdits = HashMap<String, Option<f64>>;

// A compacted base. In v1 even non-base cuts replaced the entire work map.
#[derive(Default, Deserialize, Serialize)]
pub struct Cut {
    pub cursors: Vec<Cursor>,
    // Absolute Unix seconds. An interrupted reconciliation is due immediately.
    pub work: HashMap<String, f64>,
    pub rows: Rows,
}

#[derive(Deserialize, Serialize)]
struct Delta {
    cursors: Vec<Cursor>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    work: WorkEdits,
    rows: Rows,
}

impl Cut {
    fn apply(&mut self, delta: Delta) {
        self.cursors = delta.cursors;
        for (key, at) in delta.work {
            if let Some(at) = at {
                self.work.insert(key, at);
            } else {
                self.work.remove(&key);
            }
        }
        self.apply_rows(delta.rows);
    }

    fn apply_rows(&mut self, rows: Rows) {
        for (key, value) in rows {
            if value.is_some() {
                self.rows.insert(key, value);
            } else {
                self.rows.remove(&key);
            }
        }
    }
}

#[derive(Default, Serialize, Deserialize)]
struct Head {
    identity: String,
    base: u64,
    end: u64,
}

pub struct Journal {
    api: Api<Object>,
    key: Key,
    uid: String,
    tail: u64,
    identity: String,
    // The actual published head, including during a version or spec change.
    head: Head,
    bytes: usize,
    // Encoded bytes excluding cursors when the last image didn't fit. A
    // cursor-only change needn't re-encode an oversized queue or projection.
    overfull: Option<usize>,
    pub image: Cut,
}

fn hash(value: impl Serialize) -> String {
    let bytes = serde_json::to_vec(&value).unwrap();
    digest(&SHA256, &bytes)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

impl Journal {
    pub async fn open(
        client: &Client,
        name: &str,
        replica: Option<&str>,
        spec: &str,
        generation: Option<&str>,
        cells: &[u32],
    ) -> Result<Self> {
        let api = Api::<Object>::new(&client.platform(), "tenon.io/v1", "tenonstreams");
        let key = (
            "default".to_owned(),
            format!("mortise-{}", &hash((name, replica))[..48]),
        );
        let retention = json!({"maxBytes":RETAIN,"whenFull":"ExpireOldest"});
        let parent = match api.get(&key.0, &key.1).await {
            Ok(obj) => obj,
            // A label-constrained GET cannot distinguish absence from denial.
            Err(e) if matches!(e.code, 403 | 404) => {
                let obj = serde_json::from_value(json!({
                    "apiVersion":"tenon.io/v1", "kind":"TenonStream",
                    "metadata":{"name":key.1,"namespace":key.0,"labels":{(LABEL):"fleet"}},
                    "spec":{"managed":true,"retention":retention}
                }))
                .map_err(Error::external)?;
                api.create(&key.0, &obj).await.map_err(Error::external)?
            }
            Err(e) => return Err(Error::external(e)),
        };
        if parent.metadata.labels.get(LABEL).map(String::as_str) != Some("fleet")
            || parent.metadata.uid.is_empty()
            || !parent.metadata.deletion_timestamp.is_empty()
            || parent.rest["spec"]["managed"] != true
            || parent.rest["spec"]["sealed"] == true
            || parent.rest["spec"]["retention"] != retention
        {
            return Err(Error::runtime(format!(
                "invalid fleet checkpoint stream {}",
                key.1
            )));
        }
        // Version the identity on the *last* chunk of each cut. Old readers
        // must never mistake a v2 delta for a complete replacement queue.
        let identity = |version| hash((version, name, replica, spec, generation, cells));
        let mut journal = Self {
            api,
            key,
            uid: parent.metadata.uid,
            tail: 0,
            identity: identity(2),
            head: Head::default(),
            bytes: 0,
            overfull: None,
            image: Cut::default(),
        };
        journal.load(&identity(1)).await?;
        Ok(journal)
    }

    async fn load(&mut self, legacy: &str) -> Result<()> {
        // An after-position above the tail returns the range without reading
        // any blocks, even when older snapshots have already expired.
        let mut read = Read {
            uid: self.uid.clone(),
            after: u64::MAX,
            headers_only: true,
            ..Read::default()
        };
        let range = self
            .api
            .records(&self.key, &read)
            .await
            .map_err(Error::external)?;
        self.tail = range.latest;
        if self.tail == 0 {
            return Ok(());
        }
        // A v1 writer that didn't recognize the published version/spec put
        // a zero head on each unfinished chunk. Walk back over just those
        // fragments; never skip a complete cut of another identity.
        read.limit = 1;
        let mut position = self.tail;
        loop {
            read.after = position - 1;
            let mut last = self
                .api
                .records(&self.key, &read)
                .await
                .map_err(Error::external)?;
            if last.latest != self.tail {
                return Err(Error::runtime("concurrent fleet checkpoint"));
            }
            let record = last
                .records
                .pop()
                .filter(|r| r.position == position)
                .ok_or_else(|| Error::runtime("missing fleet checkpoint head"))?;
            self.head = serde_json::from_value(record.headers).map_err(Error::external)?;
            if self.head.base != 0 || self.head.end != 0 {
                break;
            }
            if position <= range.earliest.max(1) {
                return Ok(());
            }
            position -= 1;
        }
        let head = &self.head;
        if (head.identity != self.identity && head.identity != legacy) || head.base < range.earliest
        {
            return Ok(());
        }
        if head.base == 0 || head.base > head.end || head.end > position {
            return Err(Error::runtime("invalid fleet checkpoint range"));
        }
        read.after = head.base - 1;
        read.limit = 0;
        read.headers_only = false;
        read.max_bytes = 32 << 20;
        let mut buf = Vec::new();
        let mut base = true;
        while read.after < head.end {
            let page = self
                .api
                .records(&self.key, &read)
                .await
                .map_err(Error::external)?;
            if page.latest != self.tail || page.records.is_empty() {
                return Err(Error::runtime("fleet checkpoint changed while reading"));
            }
            for record in page.records {
                if read.after == head.end {
                    break;
                }
                if record.position != read.after + 1
                    || record.payload.is_empty()
                    || self.bytes + record.payload.len() > MAX_CUT
                {
                    return Err(Error::runtime("invalid fleet checkpoint chunk"));
                }
                read.after = record.position;
                self.bytes += record.payload.len();
                buf.extend(record.payload);
                if record.headers["end"] == record.position {
                    let boundary: Head =
                        serde_json::from_value(record.headers).map_err(Error::external)?;
                    if boundary.base != head.base
                        || (boundary.identity != self.identity && boundary.identity != legacy)
                        || (boundary.end == head.end && boundary.identity != head.identity)
                    {
                        return Err(Error::runtime("invalid fleet checkpoint chain"));
                    }
                    if base {
                        self.image = serde_json::from_slice(&buf).map_err(Error::external)?;
                        // Like a v1 fold onto an empty projection, never pass
                        // a row tombstone to the restore callback.
                        self.image.rows.retain(|_, row| row.is_some());
                        base = false;
                    } else if boundary.identity == legacy {
                        let cut: Cut = serde_json::from_slice(&buf).map_err(Error::external)?;
                        self.image.work = cut.work;
                        self.image.cursors = cut.cursors;
                        self.image.apply_rows(cut.rows);
                    } else {
                        self.image
                            .apply(serde_json::from_slice(&buf).map_err(Error::external)?);
                    }
                    buf.clear();
                }
            }
        }
        if base || !buf.is_empty() {
            return Err(Error::runtime("incomplete fleet checkpoint"));
        }
        Ok(())
    }

    pub fn current(&self, cursors: &[Cursor]) -> bool {
        self.overfull.is_none()
            && self.bytes != 0
            && self.tail == self.head.end
            && self.image.cursors == cursors
    }

    fn prepare(&mut self, mut delta: Delta, limit: usize) -> Result<Option<(Head, Vec<u8>)>> {
        delta
            .rows
            .retain(|key, row| self.image.rows.get(key).and_then(Option::as_ref) != row.as_ref());
        delta
            .work
            .retain(|key, at| self.image.work.get(key) != at.as_ref());
        if delta.rows.is_empty() && delta.work.is_empty() {
            if self.current(&delta.cursors) {
                return Ok(None);
            }
            if let Some(bytes) = self.overfull
                && bytes
                    + serde_json::to_vec(&delta.cursors)
                        .map_err(Error::external)?
                        .len()
                    > limit
            {
                self.image.cursors = delta.cursors;
                return Ok(None);
            }
        }
        // Only a full cut may follow an interrupted multi-record write.
        // Keep ample room for both the published range and its replacement.
        let mut next = Head {
            identity: self.identity.clone(),
            base: self.head.base,
            end: 0,
        };
        let compact = self.overfull.is_some()
            || self.bytes == 0
            || self.tail != self.head.end
            || self.tail - next.base >= 127;
        let mut data = Vec::new();
        if !compact {
            serde_json::to_writer(&mut data, &delta).map_err(Error::external)?;
        }
        self.image.apply(delta);
        if compact || self.bytes + data.len() > limit || data.len() > CHUNK {
            data.clear();
            serde_json::to_writer(&mut data, &self.image).map_err(Error::external)?;
            if data.len() > limit {
                // Continue to drain work. Never truncate the projection or
                // advance the journal until a complete image fits again.
                if self.overfull.is_none() {
                    eprintln!(
                        "mortise: {}: fleet checkpoint exceeds 96 MiB; keeping last complete cut",
                        self.key.1
                    );
                }
                let cursors = serde_json::to_vec(&self.image.cursors).map_err(Error::external)?;
                self.overfull = Some(data.len() - cursors.len());
                return Ok(None);
            }
            self.overfull = None;
            next.base = self.tail + 1;
            self.bytes = 0;
        }
        self.bytes += data.len();
        next.end = self.tail + data.len().div_ceil(CHUNK) as u64;
        Ok(Some((next, data)))
    }

    pub async fn save(
        mut self,
        cursors: Vec<Cursor>,
        work: WorkEdits,
        rows: Rows,
        lease: Option<Lease>,
    ) -> Result<Self> {
        let delta = Delta {
            cursors,
            work,
            rows,
        };
        let Some((next, data)) = self.prepare(delta, MAX_CUT)? else {
            return Ok(self);
        };
        for chunk in data.chunks(CHUNK) {
            let _permit = match &lease {
                Some(l) => Some(
                    l.write()
                        .await
                        .ok_or_else(|| Error::runtime("lost lease"))?,
                ),
                None => None,
            };
            // Until the final chunk commits, the tail still points at the old
            // cut. Readers never combine a new cursor with a partial image.
            let head = if self.tail + 1 == next.end {
                &next
            } else {
                &self.head
            };
            let batch = Append {
                uid: self.uid.clone(),
                expected_tail: Some(self.tail),
                records: vec![Record {
                    headers: json!(head),
                    payload: chunk.to_vec(),
                    ..Record::default()
                }],
                ..Append::default()
            };
            let receipt = self
                .api
                .append(&self.key, &batch)
                .await
                .map_err(Error::external)?;
            if receipt.first != self.tail + 1 || receipt.last != receipt.first {
                return Err(Error::runtime("invalid fleet checkpoint receipt"));
            }
            self.tail = receipt.last;
        }
        self.head = next;
        Ok(self)
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
#[path = "../../tests/unit/checkpoint.rs"]
mod tests;
