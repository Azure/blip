use super::*;

#[test]
fn serial_can_be_visible_before_the_device_is_openable() {
    // Each read returns one datagram. The work disk arrives before root.
    let mut events = b"ACTION=add\0SUBSYSTEM=pci\0"
        .as_slice()
        .chain(b"add@/devices/block/vda\0DEVTYPE=disk\0".as_slice())
        .chain(b"add@/devices/block/vdb\0DEVTYPE=disk\0".as_slice());
    let mut scans = [
        Err(io::Error::from_raw_os_error(libc::ENOENT)),
        Err(io::Error::from_raw_os_error(libc::ENXIO)),
        Ok(Some("vdb".to_owned())),
    ]
    .into_iter();
    let disk = wait_for_disk("root", &mut events, |serial| {
        assert_eq!(serial, "root");
        scans.next().unwrap()
    });
    assert_eq!(disk.unwrap(), "vdb");
    assert_eq!(events.read(&mut [0]).unwrap(), 0, "probed on a PCI event");
}

#[test]
fn an_existing_disk_or_a_hard_error_needs_no_event() {
    let disk = wait_for_disk("root", io::empty(), |_| Ok(Some("vda".to_owned())));
    assert_eq!(disk.unwrap(), "vda");
    let err = wait_for_disk("root", io::empty(), |_| {
        Err(io::Error::from_raw_os_error(libc::EIO))
    });
    assert_eq!(err.unwrap_err().raw_os_error(), Some(libc::EIO));
}
