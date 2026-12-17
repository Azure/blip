use super::*;

#[test]
fn boot_reads_reach_distant_mount_metadata_with_a_fixed_budget() {
    // Group zero from a 4 GiB mkfs.ext4 image. The root directory starts
    // around 34 MiB; the journal is nearly 2 GiB from the superblock.
    let disk = tempfile::tempfile().unwrap();
    disk.set_len(4 << 30).unwrap();
    disk.write_all_at(&0xef53u16.to_le_bytes(), 1024 + 56)
        .unwrap();
    disk.write_all_at(&[2], 1024 + 24).unwrap();
    disk.write_all_at(&[1], 1024 + 89).unwrap();
    disk.write_all_at(&545u32.to_le_bytes(), 4096 + 8).unwrap();
    let mut inodes = [0; 4096];
    for (i, inode) in inodes.chunks_mut(256).enumerate() {
        let block: u32 = match i + 1 {
            2 => 8737,
            8 => 491520,
            11.. => 9000 + i as u32 * 32,
            _ => continue,
        };
        inode[1] = if i + 1 == 8 { 0x80 } else { 0x40 };
        inode[32..36].copy_from_slice(&0x80000u32.to_le_bytes());
        inode[40..48].copy_from_slice(&[0x0a, 0xf3, 1, 0, 4, 0, 0, 0]);
        inode[56] = 1;
        inode[60..64].copy_from_slice(&block.to_le_bytes());
    }
    disk.write_all_at(&inodes, 545 * 4096).unwrap();
    for bytes in [1 << 30, 4 << 30] {
        let mut seen = Vec::new();
        let completed = warm_ext4(bytes, |at, buf| {
            assert!(at + buf.len() as u64 <= bytes);
            assert_eq!(buf.as_ptr().align_offset(4096), 0);
            seen.push(at / 4096);
            disk.read_exact_at(buf, at).ok()
        });
        assert_eq!(completed.is_some(), bytes == 4 << 30);
        assert!(seen.contains(&8737));
        assert_eq!(seen.contains(&491520), bytes == 4 << 30);
        assert!(seen.len() * 4096 <= 512 << 10);
    }
}
