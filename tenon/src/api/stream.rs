//! The named TenonStream records subresource. A batch is one request and one append.
use super::*;
use crate::node::records::Batch;
use tenon_client::stream::{Append, Read};

pub(super) const RECORDS: &str = "tenonstreams/records";
const MAX_BYTES: usize = 32 << 20;

// The client's usual CBOR layout. Match the complete envelope in declaration
// order; headers, other layouts and all errors go through the serde decoder.
fn payload_batch(mut b: &[u8]) -> Option<Batch> {
    use ciborium_ll::{Decoder, Header};

    let map @ 0xa2..=0xa5 = *b.split_off_first()? else { return None };
    b = b.strip_prefix(b"\x63uid")?;
    let mut batch = Append { uid: ciborium::from_reader(&mut b).ok()?, ..Default::default() };
    let mut expected = 0xa2;
    if let Some(rest) = b.strip_prefix(b"\x6cexpectedTail") {
        b = rest;
        batch.expected_tail = Some(ciborium::from_reader(&mut b).ok()?);
        expected += 1;
    }
    if let Some(rest) = b.strip_prefix(b"\x68producer") {
        b = rest;
        batch.producer = Some(ciborium::from_reader(&mut b).ok()?);
        b = b.strip_prefix(b"\x68sequence")?;
        batch.sequence = Some(ciborium::from_reader(&mut b).ok()?);
        expected += 2;
    }
    if map != expected {
        return None;
    }
    b = b.strip_prefix(b"\x67records")?;
    let Header::Array(Some(count @ 1..=65536)) = Decoder::from(&mut b).pull().ok()? else {
        return None;
    };
    let bytes = b.len();
    let payloads = (0..count).map(|_| {
        b = b.strip_prefix(b"\xa1\x67payload")?;
        let Header::Bytes(Some(n)) = Decoder::from(&mut b).pull().ok()? else { return None };
        b.split_off(..n)
    });
    let batch = Batch::payloads(batch, bytes, payloads)?;
    b.is_empty().then_some(batch)
}

fn options(q: &HashMap<String, String>) -> Result<Read, ApiError> {
    let invalid = |k: &str| ApiError::bad_request(format!("invalid {k}"));
    let number = |k: &str, default, range: std::ops::RangeInclusive<u64>| {
        let Some(s) = q.get(k) else { return Ok(default) };
        s.parse().ok().filter(|n| range.contains(n)).ok_or_else(|| invalid(k))
    };
    let flag = |k: &str| match q.get(k).map(String::as_str) {
        None | Some("false" | "0") => Ok(false),
        Some("true" | "1") => Ok(true),
        _ => Err(invalid(k)),
    };
    let uid = q
        .get("uid")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::bad_request("uid is required"))?;
    Ok(Read {
        uid: uid.clone(),
        after: number("after", 0, 0..=u64::MAX)?,
        limit: number("limit", 1000, 1..=65_536)? as usize,
        max_bytes: number("maxBytes", 1 << 20, 1..=MAX_BYTES as u64)? as usize,
        headers_only: flag("headersOnly")?,
        follow: flag("follow")?,
    })
}

/// An unrestricted grant needs no extra read. If a label grants access, fence the
/// operation on the exact parent revision whose labels we checked.
async fn authorize(api: &Api, ctx: &Ctx, key: &Key, verb: &str) -> Result<u64, ApiError> {
    let check = |o| {
        ctx.authorize(&crate::authz::Request {
            verb,
            api_group: &key.group,
            resource: RECORDS,
            namespace: &key.ns,
            name: Some(&key.name),
            selector_eq: &[],
            old: o,
            new: o,
        })
    };
    let Err(denied) = check(None) else { return Ok(0) };
    if !ctx.rbac.may(&ctx.ident, verb, &key.group, RECORDS, &key.ns) {
        return Err(denied);
    }
    let parent = api.store.get(&key.data()).await?.ok_or(denied)?;
    check(parent.object())?;
    Ok(parent.rev)
}

pub(super) async fn serve(api: &Api, r: &mut Req, ns: &str, name: &str, cbor: bool) -> Resp {
    if !obj::valid_name(ns) || !obj::valid_name(name) || r.watch || r.q.contains_key("dryRun") {
        return Err(ApiError::bad_request("invalid stream records request"));
    }
    let verb = match r.method {
        Method::GET => "get",
        Method::POST => "create",
        _ => return Err(ApiError::new(405, "MethodNotAllowed", "method not allowed")),
    };
    let res = api.resolve(obj::BUILTIN_GROUP, "v1", "tenonstreams")?;
    let key = res.key(ns, name);
    let ctx = api.ctx(std::mem::take(&mut r.ident), &res, "v1");
    let rv = authorize(api, &ctx, &key, verb).await?;
    let wake = |uid: &str| {
        let hash = xxhash_rust::xxh3::xxh3_64(uid.as_bytes());
        &api.stream_wake[hash as usize % api.stream_wake.len()]
    };
    if r.method == Method::POST {
        api.check_namespace(&key)?;
        let body = r.read_limited(api, MAX_BYTES).await?;
        let ctype = header(&r.headers, CONTENT_TYPE);
        // Decode directly: a CBOR payload is arbitrary bytes, not a JSON string.
        let batch = if ctype.contains("application/cbor") {
            match payload_batch(&body) {
                Some(batch) => batch,
                None => cbor::decode_as::<Append>(&body)?.into(),
            }
        } else {
            decode_json::<Append>(ctype, &body)?.into()
        };
        if batch.uid().is_empty() {
            return Err(ApiError::bad_request("uid is required"));
        }
        let quota = api.tenant.as_ref().and_then(|t| t.storage_mb);
        let wake = wake(batch.uid());
        let receipt = api.store.append(key, rv, batch, quota, ctx.delegated).await?;
        // Replies can race and an exact retry can return an earlier receipt.
        wake.send_modify(|tail| *tail = (*tail).max(receipt.last));
        return Ok(json_response(StatusCode::CREATED, &receipt, cbor));
    }

    let read = options(&r.q)?;
    let mut charge = MemCharge::default();
    let mut fetch = async || {
        api.store
            .records(&key, rv, &read, |bytes| charge.add(api, bytes.saturating_sub(charge.bytes)))
            .await
    };
    let mut page = if read.follow {
        let mut wake = wake(&read.uid).subscribe();
        let mut last = None;
        let poll = async {
            loop {
                // Subscribe before reading so a local append racing the fetch also wakes us.
                wake.borrow_and_update();
                let page = fetch().await?;
                if !page.records.is_empty() || page.sealed {
                    return Ok(page);
                }
                last = Some(page);
                // Wait for a *new* hint past our cursor, even for a seek ahead of the
                // tail. A bucket shared with another stream can only cause extra reads.
                // Poll periodically for other API nodes and seals.
                let changed = async {
                    while wake.changed().await.is_ok() && *wake.borrow_and_update() <= read.after {}
                };
                let _ = tokio::time::timeout(Duration::from_millis(100), changed).await;
            }
        };
        match tokio::time::timeout(Duration::from_secs(10), poll).await {
            Ok(result) => result?,
            Err(_) => last.ok_or_else(|| ApiError::new(504, "Timeout", "stream read timed out"))?,
        }
    } else {
        fetch().await?
    };
    let encoded = page_bytes(&mut page, cbor, MAX_BYTES)?;
    charge.add(api, encoded.saturating_sub(charge.bytes))?;
    let response = json_response(StatusCode::OK, &page, cbor);
    charge.cover(api, &response)?;
    Ok(hold_charge(response, charge))
}

// Bound the wire size without encoding twice. Allow for separators, JSON's
// six-byte escapes and CBOR's three-byte lengths within a 16 KiB header.
fn header_bytes(v: &Value, cbor: bool) -> usize {
    let text = |s: &str| 4 + s.len() * if cbor { 1 } else { 6 };
    match v {
        Value::Object(m) => {
            4 + m.iter().map(|(k, v)| text(k) + header_bytes(v, cbor)).sum::<usize>()
        }
        Value::Array(a) => 4 + a.iter().map(|v| header_bytes(v, cbor)).sum::<usize>(),
        Value::String(s) => text(s),
        Value::Number(_) => 32,
        _ => 6,
    }
}

fn page_bytes(
    page: &mut tenon_client::stream::Page,
    cbor: bool,
    limit: usize,
) -> Result<usize, ApiError> {
    // Reserve the page and record envelopes even for maximum-width positions.
    let mut bytes = 128;
    for (i, r) in page.records.iter().enumerate() {
        let base = bytes + if cbor { 64 } else { 128 } + header_bytes(&r.headers, cbor);
        let n = r.payload.len();
        let mut end = base + if cbor { n } else { 4 * n };
        // Only inspect payload bytes when the first JSON record might still fit.
        if !cbor && i == 0 && end > limit && base + 2 * n <= limit {
            let width = |&b: &u8| 2 + usize::from(b >= 10) + usize::from(b >= 100);
            end = base + r.payload.iter().map(width).sum::<usize>();
        }
        if end > limit {
            if i == 0 {
                return Err(ApiError::new(
                    413,
                    "RequestEntityTooLarge",
                    if cbor {
                        "first record exceeds response budget"
                    } else {
                        "first record exceeds JSON response budget; retry with Accept: application/cbor"
                    },
                ));
            }
            page.records.truncate(i);
            page.next = page.records[i - 1].position;
            break;
        }
        bytes = end;
    }
    Ok(bytes)
}

#[cfg(test)]
#[path = "../../tests/unit/api_stream.rs"]
mod tests;
