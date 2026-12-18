use super::*;
use std::time::Duration;
use tenon_client::runtime::KeyQueue;
use tokio::sync::oneshot;

async fn peer(log: Vec<Record>) -> Client {
    serve(log, None).await
}

async fn serve(mut log: Vec<Record>, mut withhold: Option<oneshot::Sender<()>>) -> Client {
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    use hyper::Response;
    use tenon_client::stream::{Page, Receipt};

    let (client, _, mut calls) = crate::peer::peer().await;
    tokio::spawn(async move {
        let mut parent = None;
        while let Some((req, mut reply)) = calls.recv().await {
            let mut status = 200;
            let mut data = Vec::new();
            if req.uri().path().ends_with("/records") {
                let tail = log.len() as u64;
                if req.method() == "POST" {
                    let bytes = req.into_body().collect().await.unwrap().to_bytes();
                    let mut a: Append = ciborium::from_reader(bytes.as_ref()).unwrap();
                    assert_eq!(a.uid, "journal");
                    if a.expected_tail != Some(tail) {
                        status = 409;
                    } else {
                        let mut record = a.records.pop().unwrap();
                        record.position = tail + 1;
                        log.push(record);
                        if let Some(committed) = withhold.take() {
                            committed.send(()).unwrap();
                            reply.closed().await;
                            continue;
                        }
                        ciborium::into_writer(
                            &Receipt {
                                first: tail + 1,
                                last: tail + 1,
                            },
                            &mut data,
                        )
                        .unwrap();
                    }
                } else {
                    let q: HashMap<_, _> =
                        form_urlencoded::parse(req.uri().query().unwrap().as_bytes()).collect();
                    let after = q.get("after").map_or(0, |s| s.parse::<u64>().unwrap());
                    // One record per page exercises the fold and the final boundary.
                    let records = log
                        .iter()
                        .filter(|r| r.position > after)
                        .take(1)
                        .cloned()
                        .collect();
                    let page = Page {
                        records,
                        earliest: 1,
                        latest: tail,
                        ..Page::default()
                    };
                    ciborium::into_writer(&page, &mut data).unwrap();
                }
            } else {
                if req.method() == "POST" {
                    let bytes = req.into_body().collect().await.unwrap().to_bytes();
                    let mut object: Object = serde_json::from_slice(&bytes).unwrap();
                    object.metadata.uid = "journal".into();
                    parent = Some(object);
                }
                if let Some(object) = &parent {
                    data = serde_json::to_vec(object).unwrap();
                } else {
                    status = 403;
                }
            }
            reply
                .send(
                    Response::builder()
                        .status(status)
                        .body(Full::new(Bytes::from(data)))
                        .unwrap(),
                )
                .unwrap();
        }
    });
    client
}

async fn open(client: &Client, generation: &str) -> Result<Journal> {
    Journal::open(client, "scheduler", None, "spec", Some(generation), &[0, 2]).await
}

fn cursor(rv: u64) -> Cursor {
    serde_json::from_value(json!({"rv":rv,"membership":4})).unwrap()
}

const FRAGMENT: &[u8] = br#"{"cursors":[{"rv":999}],"work":{"#;

async fn append(j: &Journal, headers: serde_json::Value, payload: &[u8]) -> Result<()> {
    let a = Append {
        uid: j.uid.clone(),
        expected_tail: Some(j.tail),
        records: vec![Record {
            headers,
            payload: payload.to_vec(),
            ..Record::default()
        }],
        ..Append::default()
    };
    j.api.append(&j.key, &a).await.map_err(Error::external)?;
    Ok(())
}

async fn cancel_after_append(
    committed: oneshot::Receiver<()>,
    save: impl Future<Output = Result<Journal>>,
) {
    tokio::select! {
        _ = save => panic!("receipt not withheld"),
        result = committed => result.unwrap(),
    }
}

// Pinned to the v1 writer's identity, independent of the current hash function.
const LEGACY: &str = "d7db2473a4b96f7aa0bc2e9befe492d0d1e5cd11a3c3fb28908d883ebfc613f8";

// Literal old wire shape: every v1 commit (even a row delta) replaced work.
fn legacy() -> Vec<Record> {
    let first = json!({"cursors":[cursor(7)],"work":{"obsolete":0},"rows":{"s1":"1","s2":"2"}});
    let second =
        json!({"cursors":[cursor(8)],"work":{"retry":0,"timer":2000.25},"rows":{"s2":null}});
    let data = first.to_string().into_bytes();
    vec![
        Record {
            position: 1,
            headers: json!({"identity":LEGACY,"base":0,"end":0}),
            payload: data[..10].to_vec(),
            ..Record::default()
        },
        Record {
            position: 2,
            headers: json!({"identity":LEGACY,"base":1,"end":2}),
            payload: data[10..].to_vec(),
            ..Record::default()
        },
        Record {
            position: 3,
            headers: json!({"identity":LEGACY,"base":1,"end":3}),
            payload: second.to_string().into_bytes(),
            ..Record::default()
        },
    ]
}

#[tokio::test]
async fn legacy_replacements_and_incremental_edits_fold_in_one_range() -> Result<()> {
    let client = peer(legacy()).await;
    let j = open(&client, "a").await?;
    assert_eq!(
        j.key.1,
        "mortise-84bd5a593333c049a61b6dc47b9153abd2436d234c916d7a"
    );
    assert!(j.current(&[cursor(8)]));
    assert_ne!(j.identity, j.head.identity);
    assert_eq!(
        j.image.work,
        HashMap::from([("retry".into(), 0.), ("timer".into(), 2000.25)])
    );
    let j = j
        .save(vec![cursor(9)], WorkEdits::new(), Rows::new(), None)
        .await?;
    assert_eq!(j.head.identity, j.identity);
    assert_eq!(j.head.base, 1);
    let j = open(&client, "a").await?;
    assert!(j.current(&[cursor(9)]));
    assert_eq!(j.image.work.len(), 2);
    j.save(
        vec![cursor(10)],
        WorkEdits::from([("retry".into(), None), ("new".into(), Some(0.))]),
        Rows::new(),
        None,
    )
    .await?;
    let j = open(&client, "a").await?;
    assert_eq!(
        j.image.work,
        HashMap::from([("new".into(), 0.), ("timer".into(), 2000.25)])
    );
    assert_eq!(j.image.rows, Rows::from([("s1".into(), Some("1".into()))]));
    assert!(j.current(&[cursor(10)]));
    // A legacy binary cannot consume the v2 chain. If its replacement base
    // tears, it leaves a zero head instead of pointing back at v2.
    append(&j, legacy()[0].headers.clone(), FRAGMENT).await?;
    let prior = open(&client, "a").await?;
    assert_eq!(prior.image.work, j.image.work);
    assert_eq!(prior.image.cursors, j.image.cursors);
    assert_eq!(prior.image.rows, j.image.rows);
    assert!(!prior.current(&[cursor(10)]));
    // Once the old binary publishes its own base, that replacement wins.
    // The v1 reader applied row tombstones even on the first cut.
    let end = prior.tail + 1;
    append(
        &prior,
        json!({"identity":LEGACY,"base":end,"end":end}),
        br#"{"cursors":[{"rv":11,"membership":4}],"work":{"gone":0},"rows":{"s1":null}}"#,
    )
    .await?;
    let upgraded = open(&client, "a").await?;
    assert!(upgraded.current(&[cursor(11)]));
    assert_eq!(upgraded.image.work, HashMap::from([("gone".into(), 0.)]));
    assert!(upgraded.image.rows.is_empty());
    Ok(())
}

#[tokio::test]
async fn cancelled_receipt_recovers_delete_and_all_consumers_at_the_same_cut() -> Result<()> {
    let (committed, receipt) = oneshot::channel();
    let client = serve(legacy(), Some(committed)).await;
    let j = open(&client, "a").await?;
    let mut queue = KeyQueue::checkpointed();
    queue.restore("retry", Duration::ZERO, j.image.work["retry"]);
    queue.restore("timer", Duration::from_secs(1000), j.image.work["timer"]);
    let running = queue.pop().unwrap();
    // A deletion wakes both a running consumer and a sleeping one. Finishing
    // the earlier reconcile must not erase the wake for the deleted row.
    for key in ["retry", "timer"] {
        queue.push(key.into(), Duration::ZERO, 1000.25);
    }
    queue.finish(running, Ok(()));
    let rows = Rows::from([("s1".into(), None)]);
    cancel_after_append(
        receipt,
        j.save(vec![cursor(9)], queue.take_edits(), rows, None),
    )
    .await;
    let recovered = open(&client, "a").await?;
    assert!(recovered.current(&[cursor(9)]));
    assert!(recovered.image.rows.is_empty());
    assert_eq!(
        recovered.image.work,
        HashMap::from([("retry".into(), 1000.25), ("timer".into(), 1000.25)])
    );
    Ok(())
}

#[tokio::test]
async fn torn_upgrade_keeps_old_head_and_repairs_with_a_fresh_base() -> Result<()> {
    let (committed, receipt) = oneshot::channel();
    let client = serve(legacy(), Some(committed)).await;
    let next = open(&client, "b").await?;
    assert!(next.image.work.is_empty());
    let rows = Rows::from([("slarge".into(), Some("x".repeat(CHUNK)))]);
    cancel_after_append(
        receipt,
        next.save(vec![cursor(9)], WorkEdits::new(), rows, None),
    )
    .await;
    let j = open(&client, "a").await?;
    assert_eq!(j.head.identity, LEGACY);
    assert_eq!(j.image.cursors, vec![cursor(8)]);
    assert_eq!(j.image.work["timer"], 2000.25);
    assert!(!j.current(&[cursor(8)]));
    let j = j
        .save(vec![cursor(8)], WorkEdits::new(), Rows::new(), None)
        .await?;
    assert_eq!(j.head.base, 5);
    let restored = open(&client, "a").await?;
    assert_eq!(restored.image.work, j.image.work);
    assert_eq!(restored.image.rows, j.image.rows);
    assert!(restored.current(&[cursor(8)]));
    Ok(())
}

#[tokio::test]
async fn oversized_image_keeps_last_complete_cut_until_work_drains() -> Result<()> {
    let client = peer(legacy()).await;
    let mut j = open(&client, "a").await?;
    // Exercise the complete-image limit at a small scale. A *delta* can fit
    // even when the accumulated projection, cursors and queue cannot.
    let limit = 512;
    let delta = Delta {
        cursors: vec![cursor(9)],
        work: WorkEdits::from([("large".into(), Some(999.))]),
        rows: Rows::from([("slarge".into(), Some("x".repeat(405)))]),
    };
    assert!(serde_json::to_vec(&delta).unwrap().len() <= limit);
    assert!(j.prepare(delta, limit)?.is_none());
    assert!(j.overfull.is_some());
    assert!(!j.current(&[cursor(9)]));
    let cursor_only = Delta {
        cursors: vec![cursor(10)],
        work: WorkEdits::new(),
        rows: Rows::new(),
    };
    assert!(j.prepare(cursor_only, limit)?.is_none());
    let previous = open(&client, "a").await?;
    assert!(previous.current(&[cursor(8)]));
    assert!(!previous.image.work.contains_key("large"));
    assert!(!previous.image.rows.contains_key("slarge"));
    // Publish all accumulated changes in a new base, including the row that
    // wasn't present in the last durable image.
    let j = j
        .save(
            vec![cursor(11)],
            WorkEdits::from([("large".into(), None), ("timer".into(), None)]),
            Rows::new(),
            None,
        )
        .await?;
    assert_eq!(j.head.base, j.tail);
    assert!(j.bytes <= limit);
    let recovered = open(&client, "a").await?;
    assert!(recovered.current(&[cursor(11)]));
    assert_eq!(recovered.image.work, HashMap::from([("retry".into(), 0.)]));
    assert_eq!(recovered.image.rows["slarge"].as_ref().unwrap().len(), 405);
    Ok(())
}

#[tokio::test]
async fn one_change_and_cursor_only_cuts_with_100k_sleepers() -> Result<()> {
    let client = peer(Vec::new()).await;
    let mut queue = KeyQueue::checkpointed();
    for n in 0..100_000 {
        queue.push(
            format!("sleep-{n}"),
            Duration::from_millis(3_600_000 + 125 * n),
            1000.,
        );
    }
    let load = queue.workload();
    assert_eq!((load.queued, load.ready, load.running), (100_000, 0, 0));
    let j = open(&client, "a")
        .await?
        .save(vec![cursor(1)], queue.take_edits(), Rows::new(), None)
        .await?;
    let base = j.bytes;
    assert!(base > 1 << 20);
    // No-op pushes and repeated moves of the hot key coalesce before the
    // background save. A change made after the cut belongs to the next one.
    for delay in (601..=700).rev() {
        queue.push("sleep-123".into(), Duration::from_secs(delay), 1000.);
        queue.push("sleep-456".into(), Duration::from_secs(7200), 1000.);
    }
    let edit = queue.take_edits();
    assert_eq!(edit, WorkEdits::from([("sleep-123".into(), Some(1601.))]));
    let saving = j.save(vec![cursor(2)], edit, Rows::new(), None);
    queue.push("sleep-456".into(), Duration::ZERO, 1000.);
    let key = queue.pop().unwrap();
    assert_eq!(key, "sleep-456");
    queue.finish(key, Ok(()));
    let j = saving.await?;
    assert!(j.bytes - base < 256);
    assert_eq!(j.image.work.len(), 100_000);
    let edits = queue.take_edits();
    assert_eq!(edits, WorkEdits::from([("sleep-456".into(), None)]));
    let j = j.save(vec![cursor(3)], edits, Rows::new(), None).await?;
    let before = j.bytes;
    let j = j
        .save(vec![cursor(4)], queue.take_edits(), Rows::new(), None)
        .await?;
    assert!(j.bytes - before < 128);
    assert_eq!(j.head.base, 1);
    let page = j
        .api
        .records(
            &j.key,
            &Read {
                uid: j.uid.clone(),
                after: j.tail - 1,
                ..Read::default()
            },
        )
        .await
        .map_err(Error::external)?;
    let cursor_only: serde_json::Value = serde_json::from_slice(&page.records[0].payload).unwrap();
    assert!(cursor_only.get("work").is_none());
    let recovered = open(&client, "a").await?;
    assert_eq!(recovered.image.work.len(), 99_999);
    assert_eq!(recovered.image.work["sleep-123"], 1601.);
    assert!(!recovered.image.work.contains_key("sleep-456"));
    assert_eq!(recovered.image.work, j.image.work);
    assert!(recovered.current(&[cursor(4)]));
    // The normal record-count compaction must include every untouched key
    // and honor all tombstones, even after a long run of cursor-only saves.
    let mut j = recovered;
    for rv in 5..=128 {
        let before = j.bytes;
        j = j
            .save(vec![cursor(rv)], queue.take_edits(), Rows::new(), None)
            .await?;
        assert_eq!(j.head.base, 1);
        assert!(j.bytes - before < 128);
    }
    queue.push("sleep-789".into(), Duration::from_secs(300), 1000.);
    let j = j
        .save(vec![cursor(129)], queue.take_edits(), Rows::new(), None)
        .await?;
    assert_eq!(j.head.base, 129);
    let restored = open(&client, "a").await?;
    assert_eq!(restored.image.work, j.image.work);
    assert_eq!(restored.image.work["sleep-789"], 1300.);
    assert_eq!(restored.image.work["sleep-99999"], 17099.875);
    assert_eq!(restored.image.work.len(), 99_999);
    assert!(restored.current(&[cursor(129)]));
    Ok(())
}

#[tokio::test]
async fn handoff_loads_one_consistent_cut_and_fences_late_publishers() -> Result<()> {
    let client = peer(Vec::new()).await;
    let cold = open(&client, "a").await?;
    assert!(!cold.current(&[]));
    let j = cold
        .save(
            vec![cursor(8)],
            WorkEdits::from([("done".into(), Some(0.))]),
            Rows::from([
                ("sroute".into(), Some("1".into())),
                ("spool".into(), Some("2".into())),
            ]),
            None,
        )
        .await?;
    assert!(j.current(&[cursor(8)]));
    let old = open(&client, "a").await?;
    let j = j
        .save(
            vec![cursor(9)],
            WorkEdits::from([("retry".into(), Some(123.5)), ("done".into(), None)]),
            Rows::from([("spool".into(), None)]),
            None,
        )
        .await?;
    // Neither redundant rows nor a transient key between cuts append.
    let j = j
        .save(
            vec![cursor(9)],
            WorkEdits::from([("retry".into(), Some(123.5)), ("transient".into(), None)]),
            Rows::from([("spool".into(), None)]),
            None,
        )
        .await?;
    assert_eq!(j.tail, 2);
    let j = j
        .save(vec![cursor(10)], WorkEdits::new(), Rows::new(), None)
        .await?;
    assert_eq!(j.tail, 3);
    assert!(
        old.save(vec![], WorkEdits::new(), Rows::new(), None)
            .await
            .is_err()
    );
    // The previous run died after one chunk of its next snapshot. The
    // tail must still recover the complete cut, not that fragment.
    append(&j, json!(j.head), FRAGMENT).await?;
    let next = open(&client, "a").await?;
    assert_eq!(
        next.image.rows,
        Rows::from([("sroute".into(), Some("1".into()))])
    );
    assert_eq!(next.image.cursors, vec![cursor(10)]);
    assert_eq!(next.image.work, HashMap::from([("retry".into(), 123.5)]));
    // Even an idle worker has to repair an interrupted multi-chunk append.
    assert!(!next.current(&[cursor(10)]));
    let compact = next
        .save(vec![cursor(10)], WorkEdits::new(), Rows::new(), None)
        .await?;
    assert_eq!(compact.head.base, 5);
    let repaired = open(&client, "a").await?;
    assert_eq!(repaired.image.cursors, vec![cursor(10)]);
    assert_eq!(repaired.image.work["retry"], 123.5);
    // The last key is removed by an explicit tombstone.
    repaired
        .save(
            vec![cursor(10)],
            WorkEdits::from([("retry".into(), None)]),
            Rows::new(),
            None,
        )
        .await?;
    assert!(open(&client, "a").await?.image.work.is_empty());
    let stale = open(&client, "b").await?;
    assert!(
        stale.image.rows.is_empty()
            && stale.image.cursors.is_empty()
            && stale.image.work.is_empty()
    );
    Ok(())
}
