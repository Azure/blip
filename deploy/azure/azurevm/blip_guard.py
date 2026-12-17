"""Read-only guest check, sent verbatim to the fenced Azure VM."""

import fcntl
import os
from pathlib import Path
import re
import subprocess
import sys


def require(ok):
    if not ok:
        sys.exit('Blip host is not empty')


def check(phase, mode, *pool):
    # VMMs and their per-UID locks can survive agent exit. Directory reads
    # must succeed; an incomplete glob is not evidence of an empty host.
    state, runtime = Path('/var/lib/blip'), Path('/run/blip')
    require(not state.is_symlink() and (state / 'storage.key').is_file())
    fd = os.open(state, os.O_DIRECTORY)
    if phase == 'stopped':
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    for p in Path('/proc').iterdir():
        if p.name.isdecimal():
            try:
                require('cloud-hypervisor' not in os.readlink(p / 'exe'))
            except FileNotFoundError:
                pass  # exited, or kernel thread
    if runtime.exists():
        for d in runtime.iterdir():
            if d.is_dir():
                require(not {'pid', 'config.json', 'api.sock', 'vsock.sock'}.intersection(os.listdir(d)))
    locks = state / 'vmm-locks'
    if locks.exists():
        for lock in locks.iterdir():
            require(lock.is_file() and not lock.is_symlink())
            with lock.open('rb') as f:
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
    if mode == 'handoff':
        return  # the executor checks snapshot mirrors before discarding a disk

    # Reject *all* device records (including unpublished clones, stripe
    # shards, caches, imports and retired state), even without an API owner.
    legacy = Path('/var/lib/dowel')
    require(not legacy.is_symlink() and (not legacy.exists() or not os.listdir(legacy)))
    for p in state.iterdir():
        require(not p.is_symlink())
        if p.name in ('storage.key', 'wireguard.key'):
            require(p.is_file())
        elif p.name in ('boot-assets', 'vmm-locks', 'slabs'):
            require(p.is_dir())
        else:
            require(p.name in ('export', 'mnt') and not os.listdir(p))
    slabs = state / 'slabs'
    files = set(os.listdir(slabs)) if slabs.exists() else set()
    names = subprocess.check_output(['dmsetup', 'info', '-c', '--noheadings', '-o', 'name'], text=True)
    mapped = {n for n in names.split() if n.startswith('blip-')}
    if not pool:
        require(not files and not mapped)
        return

    # Only the standard add-host file-backed pool. Its rounded API freeMiB
    # cannot establish emptiness: check exact kernel data-block usage too.
    uid, gib = pool
    slab = slabs / (uid + '-0')
    require(files == {slab.name} and not slab.is_symlink() and slab.is_file() and slab.stat().st_size == int(gib) << 30)
    dm = 'blip-' + uid
    require(mapped == {dm, dm + '-all', dm + '-data', dm + '-meta'})
    # A stale Ready status or a surviving mapper after a slab replacement
    # cannot vouch for the bytes that the pool finalizer will unlink.
    loop = subprocess.check_output(['losetup', '-j', slab, '-nO', 'MAJ:MIN'], text=True).split()
    table = subprocess.check_output(['dmsetup', 'table', dm + '-all'], text=True).split()
    require(len(loop) == 1 and table == ['0', str((slab.stat().st_size >> 9) - 2048), 'linear', loop[0], '2048'])
    status = subprocess.check_output(['dmsetup', 'status', dm], text=True).splitlines()
    require(len(status) == 1)
    fields = status[0].split()
    require(len(fields) >= 8 and fields[2] == 'thin-pool' and re.fullmatch('0/[1-9][0-9]*', fields[5])
            and fields[6:8] == ['-', 'rw'] and 'needs_check' not in fields)


if __name__ == '__main__':
    check(*sys.argv[1:])
