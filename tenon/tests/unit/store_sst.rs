mod tests {
    use super::*;
    use crate::store::disk::{DiskOp, Hook, Hooked};
    use crate::store::{Disk, SimDisk};
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

    /// A cache key set and byte sum must always mirror the CLOCK ring, with no duplicates.
    fn check_cache(cache: &Cache) {
        let mut ring: Vec<_> = cache.clock.iter().copied().collect();
        let mut map: Vec<_> = cache.map.keys().copied().collect();
        ring.sort_unstable();
        map.sort_unstable();
        assert_eq!(ring, map, "one ring entry per cached key");
        assert_eq!(cache.used, cache.map.values().map(|s| s.bytes).sum::<usize>());
        assert!(cache.used <= cache.cap, "cached bytes exceed cap");
    }

    fn keys(cache: &Cache) -> Vec<(u64, u64)> {
        let mut keys: Vec<_> = cache.map.keys().copied().collect();
        keys.sort_unstable();
        keys
    }

    fn put_block(disk: &dyn Disk, off: u64, data: &[u8]) {
        let mut raw = data.to_vec();
        put_u32(&mut raw, crc32c::crc32c(data));
        disk.write_at("sst.1", off, &raw).unwrap();
    }

    /// Counts physical-user-space `read_at` calls, not cluster or device I/O.
    fn counting_disk(seed: u64) -> (Hooked<impl Hook>, Arc<AtomicUsize>) {
        let reads = Arc::new(AtomicUsize::new(0));
        let counted = reads.clone();
        let disk = Hooked::new(SimDisk::new(seed), move |op, _| {
            if op == DiskOp::Read {
                counted.fetch_add(1, Relaxed);
            }
            Ok(())
        });
        (disk, reads)
    }

    #[test]
    fn corrupt_block_offsets_are_errors_not_panics() {
        let disk = SimDisk::new(1);
        disk.create("sst.1").unwrap();
        disk.write_at("sst.1", 0, &[0u8; 8]).unwrap();
        let cache = RefCell::new(Cache::new(1024));

        // A corrupt manifest can point the index outside the file.
        let outside =
            SstMeta { id: 1, min: Vec::new(), max: Vec::new(), index_off: u64::MAX, index_len: 4 };
        assert!(SstIter::new(&disk, &cache, &outside, &[]).is_err());

        // A corrupt index entry can point a data block at an absurd offset/length.
        let mut index = Vec::new();
        put_bytes(&mut index, &[]); // no bloom filter
        put_bytes(&mut index, b"k");
        put_u64(&mut index, u64::MAX);
        put_u32(&mut index, u32::MAX);
        let mut file = index.clone();
        put_u32(&mut file, crc32c::crc32c(&index));
        disk.write_at("sst.1", 0, &file).unwrap();
        let meta = SstMeta {
            id: 1,
            min: Vec::new(),
            max: Vec::new(),
            index_off: 0,
            index_len: index.len() as u32,
        };
        let mut it = SstIter::new(&disk, &cache, &meta, &[]).unwrap();
        assert!(it.next(&disk, &cache).is_err());
    }

    /// Every lookup checks the byte and ring invariants, including repeated
    /// hits, zero capacity, evictions, and the second chance of a hot block.
    #[test]
    fn cache_history() {
        let disk = SimDisk::new(1);
        disk.create("sst.1").unwrap();
        for i in 0..4 {
            put_block(&disk, i * 54, &[i as u8; 50]);
        }
        for cap in [0, 49, 50, 99, 100, 200] {
            let cache = RefCell::new(Cache::new(cap));
            let read = |i: u64| {
                let b = block(&disk, &cache, 1, (i * 54, 50), false).unwrap();
                assert_eq!(b.data, [i as u8; 50]);
                check_cache(&cache.borrow());
                b
            };
            let first = read(0);
            for i in 1..4 {
                let hot = read(0);
                for _ in 0..16 {
                    assert_eq!(Arc::ptr_eq(&hot, &read(0)), cap >= 50);
                }
                read(i);
                let c = cache.borrow();
                match cap {
                    0..50 => assert!(c.map.is_empty()),
                    50..100 => assert_eq!(keys(&c), [(1, i * 54)]),
                    100 => assert_eq!(keys(&c), [(1, 0), (1, i * 54)]),
                    _ => assert_eq!(c.used, (i as usize + 1) * 50),
                }
                assert_eq!(first.data, [0; 50], "evicted Arc stays readable");
            }
        }
    }

    #[test]
    fn cache_accounts_variable_blocks_exactly() {
        let disk = SimDisk::new(1);
        disk.create("sst.1").unwrap();
        put_block(&disk, 0, &[1u8; 40]);
        put_block(&disk, 44, &[2u8; 30]);
        let mut index = Vec::new();
        put_bytes(&mut index, &[]);
        for i in 0..3u8 {
            put_bytes(&mut index, &[b'a' + i]);
            put_u64(&mut index, i as u64 * 10);
            put_u32(&mut index, 10);
        }
        assert_eq!(index.len(), 55);
        put_block(&disk, 100, &index);
        let cache = RefCell::new(Cache::new(100));
        block(&disk, &cache, 1, (0, 40), false).unwrap();
        block(&disk, &cache, 1, (44, 30), false).unwrap();
        block(&disk, &cache, 1, (100, index.len() as u32), true).unwrap();
        {
            let c = cache.borrow();
            assert_eq!(keys(&c), vec![(1, 44), (1, 100)]);
            assert_eq!(c.used, 30 + 67, "index charge includes 4 * pos.len()");
            assert_eq!(c.map[&(1, 100)].bytes, 67);
            check_cache(&c);
        }
        put_block(&disk, 200, &[3u8; 3]);
        block(&disk, &cache, 1, (200, 3), false).unwrap();
        {
            let c = cache.borrow();
            assert_eq!(c.used, 100, "variable blocks fill the cap exactly");
            check_cache(&c);
        }
        put_block(&disk, 300, &[4u8; 1]);
        block(&disk, &cache, 1, (300, 1), false).unwrap();
        let c = cache.borrow();
        assert_eq!(keys(&c), vec![(1, 100), (1, 200), (1, 300)], "oldest cold block is evicted");
        assert_eq!(c.used, 67 + 3 + 1);
        check_cache(&c);
    }

    /// Synthetic block trace, not a cluster benchmark: the old clear-all policy reloads hot
    /// blocks that CLOCK keeps, so this counts user-space reads expectedly.
    #[test]
    fn cache_clock_trace_needs_fewer_reads_than_clear_all() {
        let (disk, reads) = counting_disk(1);
        disk.create("sst.1").unwrap();
        for i in 0..4u64 {
            put_block(&disk, i * 54, &[i as u8; 50]);
        }
        let cache = RefCell::new(Cache::new(100));
        let trace = [0u64, 1, 0, 0, 2, 0, 1, 0, 3, 0, 2, 0, 0, 1, 0, 3];
        for i in trace {
            block(&disk, &cache, 1, (i * 54, 50), false).unwrap();
        }
        let clock_reads = reads.load(Relaxed);
        let mut resident = [false; 4];
        let mut used = 0;
        let mut clear_reads = 0;
        for i in trace {
            if resident[i as usize] {
                continue;
            }
            clear_reads += 1;
            if used + 50 > 100 {
                resident = [false; 4];
                used = 0;
            }
            resident[i as usize] = true;
            used += 50;
        }
        assert_eq!(clock_reads, 8);
        assert_eq!(clear_reads, 13);
        assert!(clock_reads < clear_reads);
        let c = cache.borrow();
        assert_eq!(c.used, 100);
        check_cache(&c);
    }

    /// Every key is found; nearly every absent key is answered from the index's bloom filter
    /// without reading a data block.
    #[test]
    fn bloom_filter_skips_data_blocks_for_absent_keys() {
        let (disk, reads) = counting_disk(1);
        let mut w = SstWriter::new(&disk, 1).unwrap();
        let key = |i: u32| format!("key{i:06}").into_bytes();
        for i in (0..2000).map(|i| 2 * i) {
            w.add(&key(i), &Base::Put(vec![1; 32]).into(), 256);
        }
        let meta = w.finish(&disk).unwrap();
        let get = |cache: &RefCell<Cache>, k: &[u8]| {
            let mut it = SstIter::new(&disk, cache, &meta, k).unwrap();
            it.get(&disk, cache, k).unwrap()
        };
        let cache = RefCell::new(Cache::new(1 << 20));
        assert!((0..2000).all(|i| get(&cache, &key(2 * i)).is_some()));
        // Room for the index, not the ~400 data blocks a filterless get would read.
        let cache = RefCell::new(Cache::new(16 << 10));
        let before = reads.load(Relaxed);
        assert!((0..2000).all(|i| get(&cache, &key(2 * i + 1)).is_none()));
        let read_count = reads.load(Relaxed) - before;
        assert!(read_count < 60, "{read_count} block reads for 2000 absent keys");
    }

    /// An empty index with a valid crc (corrupt manifest: index_len 0) used to be an
    /// "sst index" error; since storeget `pos[i.saturating_sub(1)]` indexes an empty Vec.
    #[test]
    fn empty_index_is_error_not_panic() {
        let disk = SimDisk::new(1);
        disk.create("sst.1").unwrap();
        disk.write_at("sst.1", 0, &crc32c::crc32c(&[]).to_le_bytes()).unwrap();
        let cache = RefCell::new(Cache::new(1024));
        let meta = SstMeta { id: 1, min: Vec::new(), max: Vec::new(), index_off: 0, index_len: 0 };
        assert!(SstIter::new(&disk, &cache, &meta, b"k").is_err(), "empty index accepted");
    }

    /// Round-trip `values` in 1 KiB blocks and return each block's first key and length flags.
    fn write_values(values: &[Vec<u8>]) -> Vec<(Vec<u8>, u32)> {
        let key = |i: usize| format!("key{i:06}").into_bytes();
        let disk = SimDisk::new(1);
        let mut w = SstWriter::new(&disk, 1).unwrap();
        for (i, v) in values.iter().enumerate() {
            w.add(&key(i), &Base::Put(v.clone()).into(), 1024);
        }
        let meta = w.finish(&disk).unwrap();
        let cache = RefCell::new(Cache::new(1 << 20));
        let mut it = SstIter::new(&disk, &cache, &meta, &[]).unwrap();
        let index = &it.index;
        let blocks = (index.pos.iter())
            .map(|&o| {
                let mut p = &index.data[o as usize..];
                let first = get_bytes(&mut { p }).unwrap().to_vec();
                (first, index_entry(&mut p).unwrap().1)
            })
            .collect();
        for (i, v) in values.iter().enumerate() {
            let (k, e) = it.next(&disk, &cache).unwrap().unwrap();
            assert_eq!(k, key(i));
            assert!(matches!(e.base, Base::Put(x) if x == *v), "value {i}");
        }
        assert!(it.next(&disk, &cache).unwrap().is_none());
        blocks
    }

    fn random_values(n: usize) -> Vec<Vec<u8>> {
        let mut rng = crate::repl::Rng(1);
        (0..n).map(|_| (0..64).flat_map(|_| rng.next_u64().to_le_bytes()).collect()).collect()
    }

    fn json_values(n: usize) -> Vec<Vec<u8>> {
        let v = |i| {
            format!(
                r#"{{"metadata":{{"name":"o-{i}","labels":{{"app":"web"}}}},"spec":{{"replicas":{i},"image":"registry.example/web:1.{i}"}}}}"#
            )
        };
        (0..n).map(|i| v(i).repeat(5).into_bytes()).collect()
    }

    /// A compressible key range after an incompressible one is compressed again within
    /// `MAX_SKIP` blocks.
    #[test]
    fn compression_resumes_after_incompressible_blocks() {
        let values = [random_values(2000), json_values(2000)].concat();
        let blocks = write_values(&values);
        let json = blocks.partition_point(|b| b.0.as_slice() < b"key002000".as_slice());
        assert!(json >= 900 && blocks.len() - json >= 900, "{json} of {}", blocks.len());
        assert!(blocks[..json - 1].iter().all(|b| b.1 & PACKED == 0));
        let raw = blocks[json..].iter().filter(|b| b.1 & PACKED == 0).count();
        assert!(raw <= MAX_SKIP as usize, "{raw} raw blocks after the switch");
    }
}
