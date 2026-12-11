#!/usr/bin/env python3
"""DR2A3B read-only diagnostic: no filesystem mutation, no deletion path."""
import datetime as dt
import fcntl
import hashlib
import json
import os
import re
import stat
import subprocess
import sys

MOUNT = '/mnt/mgts-rescue'
UUID = '47e19842-39b8-4086-89f2-9f9b06b808b3'
FPR = '9386FF46A9358BCFF12079E59FAB2407ADBC6BDB'
PIN = '20261210T143514Z-340514148eabc01f'
NAMES = tuple(f'vm{n}.tar.gpg' for n in (100,101,103,121,130))
RUN = re.compile(r'\d{8}T\d{6}Z-[a-f0-9]{16}')
DIRFLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
LIMIT = 512 * 1024 * 1024


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def mount_identity(fd):
    p = subprocess.run(['findmnt', '-rn', '-M', MOUNT, '-o', 'UUID,MAJ:MIN,FSTYPE'],
                       capture_output=True, text=True, check=True)
    dev = os.fstat(fd).st_dev
    need(p.stdout.split() == [UUID, f'{os.major(dev)}:{os.minor(dev)}', 'ext4'], 'mount identity')
    need(os.path.ismount(MOUNT) and os.stat(MOUNT).st_dev == dev, 'mount changed')


def private(fd, dev, directory):
    s = os.fstat(fd)
    need(s.st_dev == dev and s.st_uid == os.geteuid() and s.st_gid == os.getegid(), 'owner/device')
    if directory:
        need(stat.S_ISDIR(s.st_mode) and stat.S_IMODE(s.st_mode) == 0o700, 'directory mode')
    else:
        need(stat.S_ISREG(s.st_mode) and stat.S_IMODE(s.st_mode) == 0o600 and s.st_nlink == 1, 'file mode/type/links')
    return s


def read_file(fd, name, dev, limit):
    # NONBLOCK prevents hanging on a FIFO before the file-type check.
    f = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
    try:
        s = private(f, dev, False)
        need(0 < s.st_size <= limit, 'file size')
        with os.fdopen(f, 'rb', closefd=False) as inp:
            if name == 'manifest.json':
                b = inp.read(limit + 1)
                need(len(b) == s.st_size, 'manifest length')
                return b
            return s.st_size, hashlib.file_digest(inp, 'sha256').hexdigest()
    finally:
        os.close(f)


def unique_pairs(pairs):
    result = {}
    for k, v in pairs:
        need(k not in result, 'duplicate JSON key')
        result[k] = v
    return result


def inspect(parent, name, dev, now):
    need(RUN.fullmatch(name) is not None, 'unknown directory name')
    fd = os.open(name, DIRFLAGS, dir_fd=parent)
    try:
        private(fd, dev, True)
        need(set(os.listdir(fd)) == {*NAMES, 'manifest.json'}, 'unexpected bundle files')
        raw = read_file(fd, 'manifest.json', dev, 16384)
        m = json.loads(raw, object_pairs_hook=unique_pairs)
        need(type(m) is dict and set(m) == {'run','started_utc','schema','recovery_fpr','files','verification','machines'}, 'manifest schema')
        need(m['run'] == name and m['recovery_fpr'] == FPR and m['schema'] == 'dr2b-secret-state-v1' and m['verification'] == 'full-tar-inventory-and-roundtrip', 'manifest identity')
        stamp = dt.datetime.strptime(name[:16], '%Y%m%dT%H%M%SZ').replace(tzinfo=dt.timezone.utc)
        need(stamp.strftime('%Y-%m-%dT%H:%M:%SZ') == m['started_utc'] and stamp <= now + dt.timedelta(minutes=5), 'timestamp identity/future')
        need(type(m['machines']) is dict and set(m['machines']) == {n.removesuffix('.tar.gpg') for n in NAMES}, 'machine set')
        previous = stamp
        for key in sorted(m['machines']):
            machine = m['machines'][key]
            need(type(machine) is dict and set(machine) == {'commit','tree','started_utc','completed_utc'}, 'machine schema')
            need(all(re.fullmatch(r'[0-9a-f]{40}', machine[k]) for k in ('commit','tree')), 'source identity')
            def utc(s):
                need(re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ', s) is not None, 'machine timestamp')
                return dt.datetime.strptime(s, '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=dt.timezone.utc)
            begin, end = utc(machine['started_utc']), utc(machine['completed_utc'])
            need(previous <= begin <= end <= now + dt.timedelta(minutes=5), 'machine chronology')
            previous = end
        need(type(m['files']) is dict and set(m['files']) == set(NAMES), 'file manifest')
        total = len(raw)
        for n in NAMES:
            a = m['files'][n]
            need(type(a) is dict and set(a) == {'size','sha256'} and type(a['size']) is int and 0 < a['size'] <= LIMIT and re.fullmatch(r'[a-f0-9]{64}',a['sha256']) is not None, 'file metadata')
            size, digest = read_file(fd, n, dev, LIMIT)
            need((size, digest) == (a['size'], a['sha256']), 'ciphertext integrity')
            total += size
        return (name, stamp, total, hashlib.sha256(raw).hexdigest())
    finally:
        os.close(fd)


def plan(records, pins):
    need(len(records) > 0, 'no verified backups')
    need(len({r[0] for r in records}) == len(records), 'duplicate backup')
    need(set(pins) <= {r[0] for r in records}, 'pinned backup missing')
    ordered = sorted(records, key=lambda r: (r[1], r[0]), reverse=True)
    reasons = {r[0]: [] for r in ordered}
    for name in pins:
        reasons[name].append('PIN')
    reasons[ordered[0][0]].append('LATEST')
    # Newest successful bundle in each of the latest occupied UTC/ISO buckets.
    for label, count, bucket in (
        ('HALF_DAY',28,lambda d: (d.year,d.month,d.day,d.hour//12)),
        ('DAY',30,lambda d: d.date()),
        ('WEEK',12,lambda d: tuple(d.isocalendar()[:2])),
        ('MONTH',12,lambda d: (d.year,d.month)),
    ):
        seen=set()
        for name, stamp, size, fingerprint in ordered:
            key=bucket(stamp)
            if key not in seen:
                if len(seen) == count:
                    break
                seen.add(key)
                reasons[name].append(label)
    return [(n, size, reasons[n]) for n, stamp, size, fingerprint in ordered]


def inventory(root, guard, now):
    guard(root)
    dev = os.fstat(root).st_dev
    parent = os.open('dr2b-secret-state', DIRFLAGS, dir_fd=root)
    try:
        private(parent, dev, True)
        lock = os.open('.lock', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        try:
            private(lock, dev, False)
            fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
            names = set(os.listdir(parent))
            need('.lock' in names and all(RUN.fullmatch(n) for n in names - {'.lock'}), 'unknown/staging entries')
            rows = [inspect(parent, n, dev, now) for n in sorted(names - {'.lock'})]
            guard(root)
            need(set(os.listdir(parent)) == names, 'inventory changed')
            return plan(rows, [PIN])
        finally:
            os.close(lock)
    finally:
        os.close(parent)


def main():
    need(os.geteuid() == 0 and not sys.flags.optimize, 'execution identity')
    fd = os.open(MOUNT, DIRFLAGS)
    try:
        rows = inventory(fd, mount_identity, dt.datetime.now(dt.timezone.utc))
    finally:
        os.close(fd)
    for n, size, reasons in rows:
        print(('KEEP' if reasons else 'WOULD_PRUNE'), n, size, ','.join(reasons) or '-')
    print('KEEP_COUNT='+str(sum(bool(r[2]) for r in rows)))
    print('WOULD_PRUNE_COUNT='+str(sum(not r[2] for r in rows)))
    print('RESULT=PASS_DR2B_ROTATION_DRY_RUN')


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, TypeError, KeyError, AttributeError, subprocess.SubprocessError) as exc:
        print('RESULT=STOP_DR2B_ROTATION_DRY_RUN', type(exc).__name__, file=sys.stderr)
        sys.exit(1)
