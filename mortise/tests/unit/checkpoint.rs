use super::*;

#[tokio::test]
async fn handoff_loads_one_consistent_cut_and_fences_late_publishers() -> Result<()> {
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    use hyper::Response;
    use tenon_client::stream::{Page, Receipt};

    let (client, _, mut calls) = crate::peer::peer().await;
    let server = async {
        let mut parent = None;
        let mut log = Vec::<Record>::new();
        while let Some((req, reply)) = calls.recv().await {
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
    };
    let test = async {
        let open = |generation| {
            Journal::open(
                &client,
                "scheduler",
                None,
                "spec",
                Some(generation),
                &[0, 2],
            )
        };
        let cursor = |rv| serde_json::from_value(json!({"rv":rv,"membership":4})).unwrap();
        let cold = open("a").await?;
        assert!(!cold.current(&[]));
        let j = cold
            .save(
                vec![cursor(8)],
                Some(HashMap::from([("done".into(), 0.)])),
                Rows::from([
                    ("sroute".into(), Some("1".into())),
                    ("spool".into(), Some("2".into())),
                ]),
                None,
            )
            .await?;
        assert!(j.current(&[cursor(8)]));
        let old = open("a").await?;
        let j = j
            .save(
                vec![cursor(9)],
                Some(HashMap::from([("retry".into(), 123.5)])),
                Rows::from([("spool".into(), None)]),
                None,
            )
            .await?;
        // A redundant projection row does not append. Advancing just the
        // cursor must still publish the retry from the preceding snapshot.
        let j = j
            .save(
                vec![cursor(9)],
                None,
                Rows::from([("spool".into(), None)]),
                None,
            )
            .await?;
        assert_eq!(j.tail, 2);
        let j = j.save(vec![cursor(10)], None, Rows::new(), None).await?;
        assert_eq!(j.tail, 3);
        assert!(old.save(vec![], None, Rows::new(), None).await.is_err());
        // The previous run died after one chunk of its next snapshot. The
        // tail must still recover the complete cut, not that fragment.
        let a = Append {
            uid: j.uid.clone(),
            expected_tail: Some(j.tail),
            records: vec![Record {
                headers: json!(j.head),
                payload: b"{\"cursors\": [".to_vec(),
                ..Record::default()
            }],
            ..Append::default()
        };
        j.api.append(&j.key, &a).await.map_err(Error::external)?;
        let next = open("a").await?;
        assert_eq!(
            next.image.rows,
            Rows::from([("sroute".into(), Some("1".into()))])
        );
        assert_eq!(next.image.cursors, vec![cursor(10)]);
        assert_eq!(next.image.work, HashMap::from([("retry".into(), 123.5)]));
        // Even an idle worker has to repair an interrupted multi-chunk append.
        assert!(!next.current(&[cursor(10)]));
        let compact = next.save(vec![cursor(10)], None, Rows::new(), None).await?;
        assert_eq!(compact.head.base, 5);
        let repaired = open("a").await?;
        assert_eq!(repaired.image.cursors, vec![cursor(10)]);
        assert_eq!(repaired.image.work["retry"], 123.5);
        // An explicit empty queue differs from no queue changes.
        repaired
            .save(vec![cursor(10)], Some(HashMap::new()), Rows::new(), None)
            .await?;
        assert!(open("a").await?.image.work.is_empty());
        let stale = open("b").await?;
        assert!(
            stale.image.rows.is_empty()
                && stale.image.cursors.is_empty()
                && stale.image.work.is_empty()
        );
        Ok(())
    };
    tokio::select! {
        r = test => r,
        _ = server => panic!("mock peer stopped"),
        _ = tokio::time::sleep(std::time::Duration::from_secs(10)) => panic!("checkpoint timeout"),
    }
}
