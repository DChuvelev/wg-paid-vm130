"""Offline library only: no CLI, no production invocation or installation.
Call only after a successful capture with exact expected run ID. The caller must
supply an already-open mount directory and its real mount guard in production.
"""
import datetime as dt
import fcntl
import os
import secrets
import stat
import dr2b_rotation_plan as r

# Bound deletion per run; a large backlog requires separately reviewed handling.
MAX_PRUNE = 24


def rotate(root, guard, now, expected_run, pins=(r.PIN,), *, dry_run=True):
    r.need(type(dry_run) is bool, 'dry run flag')
    r.need(r.PIN in pins, 'mandatory independent pin')
    r.need(r.RUN.fullmatch(expected_run) is not None, 'expected capture id')
    guard(root)
    dev = os.fstat(root).st_dev
    parent = os.open('dr2b-secret-state', r.DIRFLAGS, dir_fd=root)
    try:
        r.private(parent, dev, True)
        lock = os.open('.lock', os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        try:
            r.private(lock, dev, False)
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            names = set(os.listdir(parent))
            r.need('.lock' in names and all(r.RUN.fullmatch(n) for n in names - {'.lock'}), 'unknown/staging/quarantine entries')
            rows = [r.inspect(parent, n, dev, now) for n in sorted(names - {'.lock'})]
            result = r.plan(rows, pins)
            r.need(result[0][0] == expected_run, 'freshest bundle is not expected capture')
            stamp = next(x[1] for x in rows if x[0] == expected_run)
            r.need(now - dt.timedelta(minutes=45) <= stamp <= now + dt.timedelta(minutes=5), 'capture not fresh')
            candidates = [n for n, size, reasons in result if not reasons]
            r.need(len(candidates) <= MAX_PRUNE, 'prune limit')
            guard(root)
            r.need(set(os.listdir(parent)) == names, 'inventory changed')
            if dry_run or not candidates:
                return result, []
            # Recheck each candidate, then atomically move it out of the regular
            # namespace. A crash leaves an explicitly recognizable quarantine
            # entry; later rotation refuses it, never guesses what to remove.
            q = '.prune-' + secrets.token_hex(16)
            os.mkdir(q, 0o700, dir_fd=parent)
            qfd = os.open(q, r.DIRFLAGS, dir_fd=parent)
            moved = []
            try:
                r.private(qfd, dev, True)
                os.fsync(parent)
                for name in candidates:
                    guard(root)
                    r.need(r.inspect(parent, name, dev, now) in rows, 'candidate changed')
                    os.rename(name, name, src_dir_fd=parent, dst_dir_fd=qfd)
                    moved.append(name)
                    os.fsync(qfd); os.fsync(parent)
                # Verify every kept bundle still exists and matches the original
                # inventory before permanently unlinking anything.
                guard(root)
                r.need(set(os.listdir(parent)) == (names - set(moved)) | {q}, 'post-stage inventory changed')
                for name, size, reasons in result:
                    if reasons:
                        r.need(r.inspect(parent, name, dev, now) in rows, 'retained bundle changed')
                for name in moved:
                    guard(root)
                    r.need(r.inspect(qfd, name, dev, now) in rows, 'quarantined bundle changed')
                for name in moved:
                    guard(root)
                    fd = os.open(name, r.DIRFLAGS, dir_fd=qfd)
                    try:
                        r.private(fd, dev, True)
                        r.need(set(os.listdir(fd)) == {*r.NAMES, 'manifest.json'}, 'quarantine content')
                        # Only exact file names; no recursive unlink or glob.
                        for n in (*r.NAMES, 'manifest.json'):
                            os.unlink(n, dir_fd=fd)
                        os.fsync(fd)
                    finally:
                        os.close(fd)
                    os.rmdir(name, dir_fd=qfd)
                    os.fsync(qfd)
            finally:
                os.close(qfd)
            os.rmdir(q, dir_fd=parent)
            os.fsync(parent)
            return result, moved
        finally:
            os.close(lock)
    finally:
        os.close(parent)
