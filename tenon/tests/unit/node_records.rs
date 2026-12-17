use super::*;
use crate::obj::{Ctx, Op};

fn new_stream() -> (Key, Op, Ctx) {
    let mut ctx = Ctx::default();
    ctx.ident.groups.push("system:masters".into());
    let key = obj::parse_data_key(&obj::data_key(obj::STREAM_TYPE, "default", "log")).unwrap();
    let object =
        json!({"spec":{"retention":{"maxBytes":8192,"maxAge":"1h","whenFull":"ExpireOldest"}}});
    (key.clone(), Op::Create { key, object }, ctx)
}

/// Deliver batches out of order, losing either a proposal or its reply. The reference log
/// records only committed deliveries. Even with a new leader's clock behind, a retry must
/// return the original positions and leave no second copy in a reader's page.
#[test]
fn stream_append_dst() {
    crate::sim::for_seeds(32, |seed| {
        obj::sim_start(seed);
        let mut rng = repl::Rng(seed);
        let (key, op, ctx) = new_stream();
        let parent = obj::evaluate(&op, &ctx, None, 1, &obj::now_rfc3339()).unwrap();
        let uid = parent.object()["metadata"]["uid"].as_str().unwrap();
        let p = prefix(&key, uid);
        let mut rows = std::collections::BTreeMap::<Vec<u8>, Vec<u8>>::new();
        let mut committed = [None; 16];
        let mut expected = vec![];
        let mut clock = 0;

        // After the faulty prefix, retry every sequence once on a healthy leader.
        for step in 0..80 {
            obj::sim_time(step * 10 + rng.below(100));
            let seq = if step < 64 { rng.below(16) } else { step - 64 } as usize;
            let count = 1 + seq as u64 % 4;
            let records = (0..count)
                .map(|i| Record { payload: vec![seq as u8, i as u8], ..Default::default() });
            let inline = pack(records.collect()).unwrap();
            let tail = committed[seq].unwrap_or(expected.len() as u64);
            let action = Action::Publish(Publish {
                rv: 1,
                delegated: false,
                expected: Some(tail),
                count,
                size: inline.len() as u64,
                token: Some((hash(&[seq as u8]), hash(&inline))),
                block: None,
                inline,
            });
            let op = Write { key: key.clone(), uid: uid.into(), quota: None, action };
            let mut muts = vec![];
            let (receipt, delta) =
                op.apply(Some(&parent.record), |k| Ok(rows.get(k).cloned()), &mut muts).unwrap();
            assert_eq!(receipt, Some(json!({"first":tail + 1,"last":tail + count})));
            if committed[seq].is_some() {
                assert!(muts.is_empty() && delta == 0);
            } else if step >= 64 || !rng.chance(300) {
                for (kind, k, v) in muts {
                    assert_eq!(kind, 0); // All batches fit inside retention.
                    rows.insert(k.into_vec(), v.into_vec());
                }
                committed[seq] = Some(tail);
                clock = clock.max(obj::now_ms());
                expected
                    .extend((0..count).map(|i| (tail + 1 + i, clock, vec![seq as u8, i as u8])));
            }
        }

        let mut page = Page::default();
        let mut budget = 8192;
        let read = Read { limit: usize::MAX, ..Default::default() };
        for (_, v) in rows.iter().filter(|(k, _)| k[4] == b'D') {
            let span: Span = repl::decode(v).unwrap();
            let data = &rows[&row(&p, b'A', &span.first.to_be_bytes())];
            unpack(data, &span, &read, &mut page, &mut budget).unwrap();
        }
        let got = page.records.into_iter().map(|r| (r.position, r.timestamp, r.payload));
        assert_eq!(got.collect::<Vec<_>>(), expected);
    });
}

#[tokio::test]
async fn stream_retention_and_staging_fences() {
    let store = Store::spawn(None, std::time::Duration::from_secs(60));
    store.ready().await.unwrap();
    let (key, op, ctx) = new_stream();
    let stream = store.op(op, ctx.clone()).await.unwrap();
    let uid = stream.object()["metadata"]["uid"].as_str().unwrap().to_owned();
    let p = prefix(&key, &uid);
    let append = |size| {
        let batch = Append {
            uid: uid.clone(),
            records: vec![Record { payload: vec![1; size], ..Default::default() }],
            ..Default::default()
        };
        store.append(key.clone(), 0, batch, None, false)
    };
    for _ in 0..600 {
        append(2).await.unwrap();
    }
    // Exactly 20 of the small batches fit alongside the new one. Logical
    // expiry is atomic even when cleanup takes several replication entries.
    assert_eq!(append(8192 - 20 * 8 - 6).await.unwrap().first, 601);
    let mut read = Read { uid: uid.clone(), limit: 100, max_bytes: 8192, ..Default::default() };
    assert_eq!(store.records(&key, 0, &read, |_| Ok(())).await.unwrap_err().code, 410);
    read.after = 580;
    let page = store.records(&key, 0, &read, |_| Ok(())).await.unwrap();
    assert_eq!((page.earliest, page.next, page.records.len()), (581, 601, 21));
    let headers = Read { after: 600, max_bytes: 1, headers_only: true, ..read.clone() };
    let denied = store
        .records(&key, 0, &headers, |bytes| {
            assert_eq!(bytes, 8192 - 20 * 8);
            Err(ApiError::too_many("read budget"))
        })
        .await
        .unwrap_err();
    assert_eq!(denied.code, 429);
    store.clone().collect_streams().await;
    let h = head(store.get_rows(vec![p.clone()]).await.unwrap().pop().unwrap()).unwrap();
    assert_eq!((h.cleaned, h.bytes), (580, 8192));

    // Model a paused publisher. Even if a new leader's clock is behind
    // the collector, it cannot publish a reference to a reclaimed block.
    let id = Block { until: obj::now_ms() + STAGING_MS, nonce: [1; 16] };
    let write = |action| Write { key: key.clone(), uid: uid.clone(), quota: None, action };
    let stage = write(Action::Stage(id, Bytes::from_static(&[0; 6])));
    let block = stage.route();
    store.write_records(stage).await.unwrap();
    store.reclaim(&key, &uid, vec![id]).await.unwrap();
    assert_eq!(store.get_rows(vec![block]).await.unwrap(), vec![None]);
    let late = write(Action::Publish(Publish {
        rv: 0,
        delegated: false,
        expected: None,
        count: 1,
        size: 6,
        token: None,
        block: Some(id),
        inline: Bytes::new(),
    }));
    assert_eq!(store.write_records(late).await.unwrap_err().code, 409);

    // A time-expired receipt cannot acknowledge a new batch, even when
    // cleanup has not yet reached that receipt and the clock is behind.
    let sample = Append {
        uid: uid.clone(),
        records: vec![Record::default()],
        producer: Some("meter".into()),
        sequence: Some(1),
        ..Default::default()
    };
    let send = || store.append(key.clone(), 0, sample.clone(), None, false);
    for _ in 0..TRIM {
        append(1).await.unwrap();
    }
    assert_eq!(send().await.unwrap().first, 602 + TRIM as u64);
    assert!(store.sweep(&key, &uid, obj::now_ms() + STAGING_MS + 3_600_000).await.unwrap());
    let next = send().await.unwrap().first;
    assert_eq!(next, 603 + TRIM as u64);
    assert_eq!(send().await.unwrap().first, next);
    read.after = next - 1;
    assert_eq!(store.records(&key, 0, &read, |_| Ok(())).await.unwrap().earliest, next);
    store.op(Op::Delete { key, uid: Some(uid), rv: None }, ctx).await.unwrap();
    store.clone().collect_streams().await;
    assert_eq!(store.get_rows(vec![p]).await.unwrap(), vec![None]);
    store.shutdown().await;
}
