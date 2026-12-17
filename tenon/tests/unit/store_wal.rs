mod tests {
    use super::*;
    use crate::store::{Lsm, Mutation, SimDisk};

    #[test]
    fn mixed_log_slots_recover_with_a_bounded_expansion() {
        let log = vec![(vec![1], vec![7; 8192]), (vec![2], vec![9; 40])];
        let (mut raw, size) = encode(&[], &log, &[]);
        assert!(raw.len() < 1024);
        assert_eq!(size, 4 + 2 * 10 + 8192 + 40);
        assert_eq!(decode(&raw).unwrap().1, log);
        // Damaged LZ4 length must not allocate beyond the record limit,
        // or let a short decompression pass as a complete slot.
        for len in [0u32, 8191, 8193, MAX_RECORD as u32, u32::MAX] {
            raw[14..18].copy_from_slice(&len.to_le_bytes());
            assert!(decode(&raw).is_none(), "{len}");
        }
    }

    #[test]
    fn newest_wal_rejects_damage_before_a_synced_successor() {
        let disk = SimDisk::new(2);
        let mut w = Wal::create(&disk, "wal.0".into()).unwrap();
        w.push(&[Mutation::Put(vec![1], vec![2])], &[], true).unwrap();
        let bad = w.pending() as u64;
        // A damaged length must still leave the next record detectable
        // when the broken record includes a compressed replication slot.
        w.push(&[Mutation::Delete(vec![1])], &[(vec![2], vec![3; 4096])], true).unwrap();
        w.push(&[], &[(vec![3], vec![4; 70000])], true).unwrap();
        w.sync(&disk).unwrap();
        for (at, damage) in
            [(bad, 0), (bad, 9), (bad, 100), (bad, u32::MAX), (bad + 4, 0), (bad + 8, 99)]
        {
            let d = disk.clone_state();
            d.write_at(&w.name, at, &damage.to_le_bytes()).unwrap();
            d.sync(&w.name).unwrap();
            d.crash();
            let before = d.read_at(&w.name, 0, w.off as usize).unwrap();
            let opts = crate::store::Options::new(|_, _, o| o[0].to_vec(), |_, _, _| true);
            let err = Lsm::open(Box::new(d.clone()), opts).err().unwrap();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert_eq!(d.read_at(&w.name, 0, before.len()).unwrap(), before);
        }
    }

    #[test]
    fn newest_wal_rejects_damage_before_a_seal() {
        let disk = SimDisk::new(5);
        let mut w = Wal::create(&disk, "wal.0".into()).unwrap();
        w.push(&[Mutation::Delete(vec![1])], &[], true).unwrap();
        w.seal();
        w.buf[..8].fill(0);
        w.sync(&disk).unwrap();
        let err = Wal::open(&disk, w.name.clone(), true).err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(disk.size(&w.name).unwrap(), w.off);
    }

    #[test]
    fn newest_wal_rejects_checksummed_malformed_tail() {
        let disk = SimDisk::new(3);
        let mut w = Wal::create(&disk, "wal.0".into()).unwrap();
        w.push(&[Mutation::Delete(vec![])], &[], true).unwrap();
        w.buf[12] = 255;
        let crc = seeded(&w.name, &w.buf[8..]);
        w.buf[4..8].copy_from_slice(&crc.to_le_bytes());
        w.sync(&disk).unwrap();
        let err = Wal::open(&disk, w.name.clone(), true).err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(disk.size(&w.name).unwrap(), w.off);
    }

    #[test]
    fn newest_wal_torn_value_can_contain_a_valid_frame() {
        let disk = SimDisk::new(4);
        let mut w = Wal::create(&disk, "wal.0".into()).unwrap();
        w.push(&[Mutation::Delete(vec![1])], &[], true).unwrap();
        let mut value = w.buf.clone();
        value.push(0);
        w.sync(&disk).unwrap();
        w.push(&[Mutation::Put(vec![1], value)], &[], true).unwrap();
        for cut in 0..w.pending() {
            let d = disk.clone_state();
            d.write_at(&w.name, w.off, &w.buf[..cut]).unwrap();
            let (_, batches) = Wal::open(&d, w.name.clone(), true).unwrap();
            assert_eq!(batches.len(), 1);
            assert_eq!(d.size(&w.name).unwrap(), w.off);
        }
    }

    /// A torn overwrite can leave the file at its full preallocated length.
    /// Recover every byte cut, append after restart and replay as a sealed log.
    #[test]
    fn torn_append_inside_a_reserved_extent() {
        let disk = SimDisk::new(7);
        let mut w = Wal::create(&disk, "wal.0".into()).unwrap();
        w.push(&[Mutation::Put(vec![0], vec![1; (128 << 10) - 64])], &[], true).unwrap();
        w.sync(&disk).unwrap();
        w.push(&[Mutation::Put(vec![1], vec![2; 64])], &[], true).unwrap();
        w.sync(&disk).unwrap();
        let slots = vec![(vec![7], vec![8; 16384])];
        w.push(&[Mutation::Put(vec![2], vec![3; 64])], &slots, true).unwrap();
        assert!(disk.size(&w.name).unwrap() > w.off + w.pending() as u64);
        for cut in 0..=w.pending() {
            let d = disk.clone_state();
            d.write_at(&w.name, w.off, &w.buf).unwrap();
            d.crash_with(&mut |n| Some(if n == 1 { 0 } else { cut }));
            assert_eq!(d.size(&w.name).unwrap(), disk.size(&w.name).unwrap());
            let (mut next, mut rows) = Wal::open(&d, w.name.clone(), true).unwrap();
            assert_eq!(rows.len(), 2 + usize::from(cut == w.pending()), "cut {cut}");
            if cut == w.pending() {
                assert_eq!(rows[2].1, slots);
            }
            assert_eq!(d.size(&w.name).unwrap(), next.off);
            let deletion = vec![Mutation::Delete(vec![1])];
            next.push(&deletion, &[], true).unwrap();
            next.seal();
            next.sync(&d).unwrap();
            d.crash();
            rows.push((deletion, vec![]));
            let (_, sealed) = Wal::open(&d, w.name.clone(), false).unwrap();
            assert_eq!(sealed.len(), rows.len());
            for ((batch, log), (want, want_log)) in sealed.into_iter().zip(rows) {
                assert_eq!(encode(&batch, &log, &[]), encode(&want, &want_log, &[]));
            }
        }
    }

    /// A tail written but not synced (process killed before its fsync) and read by the next
    /// life must survive a later power failure: that life may have used it.
    #[test]
    fn replayed_unsynced_tail_made_durable() {
        let disk = SimDisk::new(1);
        let mut w = Wal::create(&disk, "wal.0".into()).unwrap();
        w.push(&[Mutation::Put(b"k".to_vec(), vec![1])], &[], true).unwrap();
        disk.write_at("wal.0", 0, &w.buf).unwrap();
        let opts = || crate::store::Options::new(|_, _, o| o[0].to_vec(), |_, _, _| true);
        let get = || Lsm::open(Box::new(disk.clone()), opts()).unwrap().get(b"k").unwrap();
        assert!(get().is_some());
        disk.crash();
        assert!(get().is_some());
    }
}
