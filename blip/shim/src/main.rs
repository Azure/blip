//! The init of a parked VM's initramfs. It waits for the disk whose serial is `blip.root=`
//! on the kernel command line, mounts it as the root, and runs its init in its place. A VM can
//! so boot before it has a disk, and go on the moment one is plugged in.

use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd};
use std::os::unix::process::CommandExt;
use std::process::Command;

fn main() {
    if let Err(e) = run() {
        eprintln!("blip-shim: {e}");
    }
    // The kernel panics when init exits.
    loop {
        std::thread::park();
    }
}

fn run() -> Result<(), String> {
    for d in ["/dev", "/proc", "/sys", "/newroot"] {
        drop(fs::create_dir(d));
    }
    mount("devtmpfs", "/dev", "devtmpfs", 0)?;
    console();
    mount("proc", "/proc", "proc", 0)?;
    mount("sysfs", "/sys", "sysfs", 0)?;
    let cmdline = fs::read_to_string("/proc/cmdline").map_err(|e| format!("/proc/cmdline: {e}"))?;
    let words: Vec<&str> = cmdline.split_whitespace().collect();
    let arg = |k: &str| {
        words
            .iter()
            .find_map(|w| w.strip_prefix(k)?.strip_prefix('='))
    };
    let serial = arg("blip.root")
        .or_else(|| arg("root")?.strip_prefix("/dev/disk/by-id/virtio-"))
        .ok_or("no blip.root= or virtio root= on the kernel command line")?;

    // An image can append drivers in dependency order, e.g. to have vsock
    // available as soon as the real init runs. A plain shim has only /init.
    if let Ok(list) = fs::read_to_string("/modules.load") {
        for path in list.lines() {
            let file = File::open(path).map_err(|e| format!("{path}: {e}"))?;
            let fd = file.as_raw_fd();
            if unsafe { libc::syscall(libc::SYS_finit_module, fd, c"".as_ptr(), 0) } != 0 {
                eprintln!("blip-shim: loading {path}: {}", io::Error::last_os_error());
            }
            drop(fs::remove_file(path));
        }
        drop(fs::remove_file("/modules.load"));
    }

    // Listen before looking, so that a disk plugged in between is not missed.
    let events = uevents().map_err(|e| format!("listening for devices: {e}"))?;
    let disk = wait_for_disk(serial, events, find).map_err(|e| format!("disk {serial}: {e}"))?;
    if !words.contains(&"quiet") {
        println!("blip-shim: root is {disk}");
    }

    let dev = format!("/dev/{disk}");
    let flags = if words.contains(&"rw") {
        0
    } else {
        libc::MS_RDONLY
    };
    // Like the kernel, try every filesystem unless rootfstype= names some.
    let types: Vec<String> = match arg("rootfstype") {
        Some(t) => t.split(',').map(String::from).collect(),
        None => fs::read_to_string("/proc/filesystems")
            .unwrap_or_default()
            .lines()
            .filter(|l| !l.starts_with("nodev"))
            .map(|l| l.trim().to_string())
            .collect(),
    };
    let mut r = Err(format!("{dev} has no filesystem"));
    for t in &types {
        r = mount(&dev, "/newroot", t, flags);
        if r.is_ok() {
            break;
        }
    }
    r?;

    // Switch roots the way switch_root does, keeping PID 1.
    for d in ["/dev", "/proc", "/sys"] {
        let to = format!("/newroot{d}");
        if fs::metadata(&to).is_ok_and(|m| m.is_dir()) {
            mount(d, &to, "", libc::MS_MOVE)?;
        } else {
            unsafe { libc::umount2(c(d)?.as_ptr(), libc::MNT_DETACH) };
        }
    }
    drop(fs::remove_file("/init"));
    std::env::set_current_dir("/newroot").map_err(|e| format!("/newroot: {e}"))?;
    mount(".", "/", "", libc::MS_MOVE)?;
    if unsafe { libc::chroot(c(".")?.as_ptr()) } != 0 {
        return Err(format!("chroot: {}", io::Error::last_os_error()));
    }
    std::env::set_current_dir("/").map_err(|e| format!("/: {e}"))?;
    if let Some(dns) = arg("blip.dns") {
        let body = nameservers(dns);
        if !body.is_empty() {
            drop(fs::create_dir_all("/etc"));
            if let Err(e) = fs::write("/etc/resolv.conf", body) {
                eprintln!("blip-shim: writing /etc/resolv.conf: {e}");
            }
        }
    }
    // Like the kernel, try the usual inits unless init= names one.
    let inits = match arg("init") {
        Some(i) => vec![i],
        None => vec!["/sbin/init", "/etc/init", "/bin/init", "/bin/sh"],
    };
    let mut e = String::new();
    for init in inits {
        e = format!("running {init}: {}", Command::new(init).exec());
    }
    Err(e)
}

fn wait_for_disk(
    serial: &str,
    mut events: impl Read,
    mut probe: impl FnMut(&str) -> io::Result<Option<String>>,
) -> io::Result<String> {
    // An initial scan or another disk's event can see the serial before
    // the kernel will open the block device. Its add event is still due.
    let mut ready = || match probe(serial) {
        Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ENXIO)) => Ok(None),
        result => result,
    };
    if let Some(disk) = ready()? {
        return Ok(disk);
    }
    println!("blip-shim: waiting for disk {serial}");
    let mut buf = [0; 8192];
    loop {
        let n = events.read(&mut buf)?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        // PCI and virtio events precede disk registration. Only rescan
        // for disks; a serial read itself issues a virtio request.
        if buf[..n]
            .split(|b| *b == 0)
            .any(|field| field == b"DEVTYPE=disk")
            && let Some(disk) = ready()?
        {
            return Ok(disk);
        }
    }
}

/// The name of the block device with this serial, such as vda.
fn find(serial: &str) -> io::Result<Option<String>> {
    let disk = fs::read_dir("/sys/block")?.flatten().find_map(|e| {
        let s = fs::read_to_string(e.path().join("serial")).ok()?;
        (s.trim_end_matches(['\n', '\0']) == serial)
            .then(|| e.file_name().to_string_lossy().into_owned())
    });
    if let Some(name) = &disk {
        File::open(format!("/dev/{name}"))?;
    }
    Ok(disk)
}

#[cfg(test)]
#[path = "../tests/shim/hotplug.rs"]
mod hotplug;

/// A socket on which the kernel announces each device it adds or removes.
fn uevents() -> io::Result<File> {
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
            libc::NETLINK_KOBJECT_UEVENT,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let sock = unsafe { File::from_raw_fd(fd) };
    let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    addr.nl_groups = 1;
    let (p, n) = (&raw const addr, size_of::<libc::sockaddr_nl>());
    if unsafe { libc::bind(fd, p.cast(), n as libc::socklen_t) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(sock)
}

/// Makes the console init's standard input, output and error.
fn console() {
    if let Ok(f) = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/console")
    {
        let fd = f.into_raw_fd();
        for to in 0..3 {
            unsafe { libc::dup2(fd, to) };
        }
        if fd > 2 {
            unsafe { libc::close(fd) };
        }
    }
}

fn mount(src: &str, dst: &str, fstype: &str, flags: libc::c_ulong) -> Result<(), String> {
    let (s, d, t) = (c(src)?, c(dst)?, c(fstype)?);
    let null = std::ptr::null();
    if unsafe { libc::mount(s.as_ptr(), d.as_ptr(), t.as_ptr(), flags, null) } != 0 {
        return Err(format!(
            "mounting {src} on {dst}: {}",
            io::Error::last_os_error()
        ));
    }
    Ok(())
}

fn c(s: &str) -> Result<CString, String> {
    CString::new(s).map_err(|e| format!("{s:?}: {e}"))
}

/// The resolv.conf body for a `blip.dns=` comma-separated list; empty when unset.
fn nameservers(arg: &str) -> String {
    arg.split(',')
        .filter(|d| !d.is_empty())
        .map(|d| format!("nameserver {d}\n"))
        .collect()
}

#[cfg(test)]
#[path = "../tests/unit/dns.rs"]
mod tests;
