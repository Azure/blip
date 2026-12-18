impl Net {
    // Stop immediately before socket I/O. Earlier frames occupy all but the
    // reply reserve; the test owns the receiver and controls when it drains.
    pub(crate) fn backlogged(me: u32, to: u32) -> (Self, mpsc::Receiver<Queued>) {
        let idle = tokio::spawn(std::future::pending::<()>());
        let (q, rx) = mpsc::channel(QUEUE);
        let peer = Peer {
            role: Role::Node,
            addr: String::new(),
            q,
            out: Arc::new(Semaphore::new(BATCH)),
            _outbound: Abort(idle.abort_handle()),
            inbound: None,
        };
        let client = ClientConfig::builder()
            .with_root_certificates(RootCertStore::empty())
            .with_no_client_auth();
        let mesh = Arc::new(Mesh {
            me,
            seeds_only: false,
            peers: Arc::new(RwLock::new(HashMap::from([(to, peer)]))),
            routes: Mutex::default(),
            client: Arc::new(client),
            jwt: None,
            rt: Handle::current(),
            intercept: Default::default(),
            _accept: Abort(idle.abort_handle()),
        });
        (Self { mesh, tag: None }, rx)
    }
}

mod tests {
    use super::*;

    #[tokio::test]
    async fn stale_address_does_not_mask_restarted_peer() {
        let stale = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addrs = [stale.local_addr().unwrap(), live.local_addr().unwrap()];
        let servers = tokio::spawn(async move {
            for (listener, id) in [(stale, 1), (live, 2)] {
                listener.accept().await.unwrap().0.write_u32(id).await.unwrap();
            }
        });
        let dial = try_addresses(addrs.into_iter(), |addr| async move {
            let mut tcp = TcpStream::connect(addr).await?;
            if tcp.read_u32().await? != 2 {
                return Err(io::Error::other("unexpected peer id"));
            }
            tcp.peer_addr()
        });
        assert_eq!(dial.await.unwrap(), addrs[1]);
        servers.await.unwrap();
    }

    #[test]
    fn outbound_queue_reports_entry_and_byte_limits_separately() {
        // A burst of small frames (e.g. replies) must not be dropped at an arbitrary 256 frames.
        let count = |key: &str| crate::stats::json()["mesh"][key].as_u64().unwrap();
        let (q, mut r) = mpsc::channel::<Queued>(QUEUE);
        let out = Arc::new(Semaphore::new(OUT));
        for _ in 0..16_384 {
            assert!(enqueue(&q, &out, None, vec![Bytes::from_static(b"x")], BATCH));
        }
        let full = count("send_queue_full");
        assert!(!enqueue(&q, &out, None, vec![Bytes::from_static(b"x")], BATCH));
        assert!(count("send_queue_full") > full);
        assert_eq!(out.available_permits(), OUT - QUEUE);
        while r.try_recv().is_ok() {}
        // One max-size frame takes the whole budget: the memory bound still holds.
        let big = Bytes::from(vec![0u8; MAX_FRAME]);
        let oversize = count("send_oversize");
        assert!(!enqueue(&q, &out, None, vec![big.clone(), big.clone()], BATCH));
        assert!(count("send_oversize") > oversize);
        assert_eq!(out.available_permits(), OUT);
        assert!(enqueue(&q, &out, None, vec![big.slice(..OUT - BATCH)], BATCH));
        assert!(!enqueue(&q, &out, None, vec![big.slice(..1)], BATCH));
        assert!(enqueue(&q, &out, None, vec![big.slice(..BATCH)], 0));
        assert_eq!(out.available_permits(), 0);
        assert_eq!(r.try_recv().unwrap().1[0].len(), OUT - BATCH);
        assert_eq!(r.try_recv().unwrap().1[0].len(), BATCH);
        assert!(enqueue(&q, &out, None, vec![big.clone()], BATCH));
        let bytes = count("send_bytes_full");
        assert!(!enqueue(&q, &out, None, vec![big], 0));
        assert!(count("send_bytes_full") > bytes);
    }

    #[tokio::test]
    async fn cell_tags_share_the_frame_budget_and_payload() {
        let (q, mut r) = mpsc::channel(1);
        let msg = crate::repl::encode(&crate::repl::coord::Msg::GetState);
        let large = Bytes::from(vec![42; BATCH]);
        let bytes = msg.len() + large.len() + 2 * size_of::<Tag>();
        let out = Arc::new(Semaphore::new(bytes));
        let tag = Some([0xff, 1, 255, 255]);
        assert!(enqueue(&q, &out, tag, vec![msg.clone(), large.clone()], 0));
        assert_eq!(out.available_permits(), 0);
        let mut wire = Vec::new();
        assert!(put(&mut wire, &mut vec![], r.recv().await.unwrap()).await.unwrap());
        assert_eq!(out.available_permits(), bytes);
        let mut wire = &wire[..];
        let queued = Arc::new(AtomicUsize::new(0));
        for payload in [msg, large] {
            let n = size_of::<Tag>() + payload.len();
            let budget = Arc::new(Semaphore::new(n));
            let (v, permit) = read(&mut wire, &budget).await.unwrap();
            let ptr = v[size_of::<Tag>()..].as_ptr();
            let raw = Bytes::from_owner(Held {
                body: v,
                _permit: permit,
                _queued: Some(Unconsumed::new(&queued)),
            });
            assert!(crate::repl::decode::<crate::repl::coord::Msg>(&raw).is_none());
            assert!(Net::split(1, raw.clone()).is_none());
            assert!(Net::split(255, raw.clone()).is_none());
            let (cell, body) = Net::split(256, raw).unwrap();
            assert_eq!(cell, 255);
            assert_eq!(body, payload);
            assert_eq!(body.as_ptr(), ptr);
            assert_eq!(budget.available_permits(), 0);
            drop(body);
            assert_eq!(budget.available_permits(), n);
        }
        assert!(wire.is_empty());
        assert!(Net::split(2, Bytes::from_static(&[0xff, 1, 1, 2, 0])).is_none());
        assert!(Net::split(2, Bytes::from_static(&[0xff, 1, 1])).is_none());
        assert!(Net::split(2, Bytes::from_static(&[0])).is_none());
        assert_eq!(Net::split(1, Bytes::from_static(&[0])), Some((0, Bytes::from_static(&[0]))));
    }

    #[tokio::test]
    async fn read_stops_at_the_frame_boundary() {
        let budget = Arc::new(Semaphore::new(INBOUND));
        let mut wire = Vec::new();
        for n in [0, PREALLOC + 1, 3] {
            wire.extend_from_slice(&(n as u32).to_be_bytes());
            wire.resize(wire.len() + n, 42);
        }
        wire.pop(); // truncated final frame
        let mut r = wire.as_slice();
        for n in [0, PREALLOC + 1] {
            let (body, _permit) = read(&mut r, &budget).await.unwrap();
            assert_eq!(body.len(), n);
            assert_eq!(budget.available_permits(), INBOUND - n.max(1));
        }
        assert!(read(&mut r, &budget).await.is_none());
        assert_eq!(budget.available_permits(), INBOUND);
    }

    #[tokio::test]
    async fn read_reserves_budget_before_the_body() {
        let budget = Arc::new(Semaphore::new(8));
        let huge = ((MAX_FRAME + 1) as u32).to_be_bytes();
        assert!(read(&mut &huge[..], &budget).await.is_none());
        // A frame beyond the free budget waits before its body is read.
        let mut frame = 16u32.to_be_bytes().to_vec();
        frame.extend([7u8; 16]);
        let (mut a, mut b) = tokio::io::duplex(64);
        b.write_all(&frame).await.unwrap();
        let r = tokio::time::timeout(Duration::from_millis(50), read(&mut a, &budget)).await;
        assert!(r.is_err());
        let mut rest = [0u8; 16];
        assert_eq!(a.read(&mut rest).await.unwrap(), 16); // body still unread
        let budget = Arc::new(Semaphore::new(16));
        b.write_all(&frame).await.unwrap();
        let (f, p) = read(&mut a, &budget).await.unwrap();
        assert_eq!((f.len(), budget.available_permits()), (16, 0));
        drop(p);
        assert_eq!(budget.available_permits(), 16);
    }

    #[test]
    fn cn_roles_and_canonical_ids() {
        assert_eq!(parse_cn("tenon:node:5"), Some((Role::Node, PeerId::Exact(5))));
        assert_eq!(parse_cn("tenon:coordinator:0"), Some((Role::Coordinator, PeerId::Exact(0))));
        assert_eq!(parse_cn("tenon:node:*"), Some((Role::Node, PeerId::Wildcard)));
        assert!(covers(parse_cn("tenon:node:*"), Role::Node, 7));
        assert!(!covers(parse_cn("tenon:node:*"), Role::Coordinator, 7));
        assert!(!covers(parse_cn("tenon:node:5"), Role::Node, 7));
        assert!(!covers(parse_cn("tenon:node:1005"), Role::Node, 2005));
        for bad in [
            "tenon:node:+5",
            "tenon:node:05",
            "tenon:node:",
            "tenon:node:5 ",
            "5",
            "tenon:node:99999999999",
            "tenon:node:**",
            "tenon:node:@",
            "tenon:node:@+5",
            "tenon:node:@-1",
            "tenon:node:@00",
            "tenon:node:@05",
            "tenon:node:@5 ",
            "tenon:node:@1000",
            "tenon:coordinator:@5",
        ] {
            assert_eq!(parse_cn(bad), None, "{bad}");
        }
    }

    #[test]
    fn ordinal_cn_covers_only_generations_of_one_node() {
        for n in [0, 5, 999] {
            let cn = format!("tenon:node:@{n}");
            assert!(!covers(parse_cn(&cn), Role::Node, n));
            for id in [1000 + n, 2000 + n, 21000 + n] {
                assert!(covers(parse_cn(&cn), Role::Node, id));
                assert!(!covers(parse_cn(&cn), Role::Node, id + 1));
                assert!(!covers(parse_cn(&cn), Role::Coordinator, id));
            }
        }
    }
}
