//! Records and requests for the `tenonstreams/records` subresource.

use crate::{Api, Bytes, CBOR, Error, Key, Method, Resource, Result, enc, is_zero};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt::Write;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct Record {
    #[serde(skip_serializing_if = "is_zero")]
    pub position: u64,
    /// Unix time in milliseconds.
    #[serde(skip_serializing_if = "is_zero")]
    pub timestamp: u64,
    #[serde(skip_serializing_if = "Value::is_null")]
    pub headers: Value,
    #[serde(with = "serde_bytes", skip_serializing_if = "Vec::is_empty")]
    pub payload: Vec<u8>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct Append {
    pub uid: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_tail: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub producer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sequence: Option<u64>,
    #[serde(deserialize_with = "batch")]
    pub records: Vec<Record>,
}

// An empty CBOR record is one byte. Enforce the count while decoding, before
// a small wire request can allocate millions of Record structs.
fn batch<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Vec<Record>, D::Error> {
    struct Batch;
    impl<'de> serde::de::Visitor<'de> for Batch {
        type Value = Vec<Record>;

        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("1..65536 stream records")
        }

        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> std::result::Result<Self::Value, A::Error> {
            let mut records = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(65536));
            while let Some(record) = seq.next_element()? {
                if records.len() == 65536 {
                    return Err(serde::de::Error::invalid_length(65537, &self));
                }
                records.push(record);
            }
            Ok(records)
        }
    }
    d.deserialize_seq(Batch)
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Receipt {
    pub first: u64,
    pub last: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Page {
    pub records: Vec<Record>,
    pub next: u64,
    pub earliest: u64,
    pub latest: u64,
    pub sealed: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Read {
    pub uid: String,
    #[serde(skip_serializing_if = "is_zero")]
    pub after: u64,
    #[serde(skip_serializing_if = "is_zero")]
    pub limit: usize,
    #[serde(skip_serializing_if = "is_zero")]
    pub max_bytes: usize,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub headers_only: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub follow: bool,
}

impl<T: Resource> Api<T> {
    /// Append a batch to a TenonStream and return its inclusive position range.
    pub async fn append(&self, key: &Key, batch: &Append) -> Result<Receipt> {
        let (client, ns) = self.client.resolve_namespace(&key.0)?;
        let path = self.path(ns, &key.1) + "/records";
        let mut body = Vec::new();
        ciborium::into_writer(batch, &mut body).map_err(|e| Error::new("BadRequest", e))?;
        client
            .call_inner(Method::POST, &path, CBOR, CBOR, body.into(), false)
            .await
            .map_err(|e| e.error)
    }

    /// Read one page after a position. With `follow`, wait a bounded time for records.
    pub async fn records(&self, key: &Key, read: &Read) -> Result<Page> {
        if read.uid.is_empty() {
            return Err(Error::new("BadRequest", "missing stream UID"));
        }
        let (client, ns) = self.client.resolve_namespace(&key.0)?;
        let mut q = self.path(ns, &key.1) + "/records?uid=" + &enc(&read.uid);
        if read.after != 0 {
            let _ = write!(q, "&after={}", read.after);
        }
        if read.limit != 0 {
            let _ = write!(q, "&limit={}", read.limit);
        }
        if read.max_bytes != 0 {
            let _ = write!(q, "&maxBytes={}", read.max_bytes);
        }
        if read.headers_only {
            q += "&headersOnly=true";
        }
        if read.follow {
            q += "&follow=true";
        }
        // A long poll is deliberately slow; use a watch slot to avoid hedging it.
        client
            .call_inner(Method::GET, &q, CBOR, "", Bytes::new(), read.follow)
            .await
            .map_err(|e| e.error)
    }
}
