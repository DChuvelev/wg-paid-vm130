#!/usr/bin/env python3
"""VM130 coordination only. Existing STEP and backup results are authoritative."""
import contextlib
import fcntl
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
FD_ENV = 'ROUTER_BACKUP_COORD_FD'
KIND_ENV = 'ROUTER_BACKUP_COORD_KIND'
STEP_ENV = 'ROUTER_BACKUP_COORD_STEP'
RESUME_ENV = 'ROUTER_BACKUP_COORD_RESUME'
PERIOD = {'a': (3600, 0), 'b': (43200, 1800)}


def need(ok):
    if not ok:
        raise RuntimeError('coordination state invalid')


def name_ok(name):
    return isinstance(name, str) and re.fullmatch(r'[A-Za-z0-9_.-]{1,200}', name) is not None


class State:
    def __init__(self, base=BASE):
        self.path = Path(base) / 'state/step-backup-coordination'
        self.dfd = os.open(self.path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            self.check(os.fstat(self.dfd), 0o700, stat.S_ISDIR)
        except BaseException:
            os.close(self.dfd)
            raise

    @staticmethod
    def check(s, mode, kind):
        need(kind(s.st_mode) and stat.S_IMODE(s.st_mode) == mode and
             (s.st_uid, s.st_gid) == (os.geteuid(), os.getegid()))

    def open(self, name, flags):
        fd = os.open(name, flags | os.O_NOFOLLOW, 0o600, dir_fd=self.dfd)
        try:
            s = os.fstat(fd)
            self.check(s, 0o600, stat.S_ISREG)
            need(s.st_nlink == 1)
            return fd
        except BaseException:
            os.close(fd)
            raise

    def close(self):
        os.close(self.dfd)

    @contextlib.contextmanager
    def lock(self, wait=False):
        fd = self.open('lock', os.O_RDWR)
        try:
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if not wait:
                        raise
                    print('STEP_WAITING_FOR_BACKUP_OR_STEP', file=sys.stderr, flush=True)
                    time.sleep(2)
            yield fd
        finally:
            # Never LOCK_UN: detached children may still own this description.
            os.close(fd)

    def inherited(self, fd):
        probe = self.open('lock', os.O_RDWR)
        try:
            a, b = os.fstat(probe), os.fstat(fd)
            need((a.st_dev, a.st_ino) == (b.st_dev, b.st_ino))
            try:
                fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                pass
            else:
                raise RuntimeError('lock not held')
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        finally:
            os.close(probe)

    def read(self, name):
        with os.fdopen(self.open(name, os.O_RDONLY), 'r') as f:
            return json.loads(f.read(4096))

    def write(self, name, value):
        fd, tmp = tempfile.mkstemp(prefix='.tmp-', dir=self.path)
        try:
            with os.fdopen(fd, 'w') as f:
                json.dump(value, f, sort_keys=True)
                f.write('\n'); f.flush(); os.fsync(f.fileno())
            os.replace(tmp, self.path / name)
            os.fsync(self.dfd)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    def marker(self):
        value = self.read('step.json')
        need(value is None or (type(value) is dict and set(value) == {'step', 'sha'} and
             name_ok(value['step']) and re.fullmatch(r'[0-9a-f]{64}', value['sha'])))
        return value

    def begin(self, fd, step, sha, resume=None):
        self.inherited(fd)
        need(name_ok(step) and re.fullmatch(r'[0-9a-f]{64}', sha))
        old = self.marker()
        if old is not None:
            if resume != old['step']:
                print('UNRESOLVED_STEP=' + old['step'], file=sys.stderr, flush=True)
                raise RuntimeError('explicit continuation required')
        else:
            need(resume is None)
        self.write('step.json', {'step': step, 'sha': sha})

    def finish(self, fd, step):
        self.inherited(fd)
        old = self.marker()
        need(old is not None and old['step'] == step)
        self.write('step.json', None)


def slot(kind, now):
    period, offset = PERIOD[kind]
    return (int(now) - offset) // period * period + offset


def init(base=BASE, covered_a=0, covered_b=0):
    path = Path(base) / 'state/step-backup-coordination'
    path.mkdir(mode=0o700)  # explicit activation only; never recreate a missing state
    parent_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(parent_fd)
    finally:
        os.close(parent_fd)
    with os.fdopen(os.open(path/'lock', os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as f:
        os.fsync(f.fileno())
    s = State(base)
    try:
        with s.lock():
            s.write('step.json', None)
            for k, v in [('a', covered_a), ('b', covered_b)]:
                need(type(v) is int and (v == 0 or slot(k, v) == v))
                s.write('last-'+k+'.json', v)
    finally:
        s.close()


def inherited_fd(s, kind=None):
    fd = int(os.environ[FD_ENV])
    need(fd >= 3 and os.environ[KIND_ENV] in ('step', 'backup'))
    s.inherited(fd)
    if kind is not None:
        need(os.environ[KIND_ENV] == kind)
    if os.environ[KIND_ENV] == 'step':
        m = s.marker()
        need(m is not None and m['step'] == os.environ[STEP_ENV])
    else:
        need(s.marker() is None)
    return fd


def schedule(kind, callback, base=BASE, now=None, emit=print):
    """One attempt per slot. Deferred slots coalesce; actual failure keeps old policy."""
    s = State(base)
    started = False
    try:
        try:
            with s.lock() as fd:
                due = slot(kind, time.time() if now is None else now)
                last = s.read('last-'+kind+'.json')
                need(type(last) is int and (last == 0 or slot(kind, last) == last))
                if due <= last:
                    return 0
                if s.marker() is not None:
                    emit('RESULT=DEFER_BACKUP_STEP_UNRESOLVED')
                    return 0
                # Record before launch: interrupted or failed attempts are not replayed
                # every five minutes. Normal next scheduled slot remains available.
                s.write('last-'+kind+'.json', due)
                started = True
                return callback(fd)
        except BlockingIOError:
            if started:
                raise
            emit('RESULT=DEFER_BACKUP_COORDINATION_BUSY')
            return 0
    finally:
        s.close()


def capture_child(fd, argv, **kwargs):
    env = dict(os.environ)
    env.update({FD_ENV: str(fd), KIND_ENV: 'backup'})
    env.pop(STEP_ENV, None)
    return subprocess.run(argv, env=env, pass_fds=(fd,), **kwargs)


def manual(argv):
    s = State()
    try:
        if FD_ENV in os.environ or KIND_ENV in os.environ:
            fd = inherited_fd(s)
            os.set_inheritable(fd, True)
            os.execvp(argv[0], argv)
        with s.lock() as fd:
            need(s.marker() is None)
            os.set_inheritable(fd, True)
            os.environ.update({FD_ENV: str(fd), KIND_ENV: 'backup'})
            os.execvp(argv[0], argv)
    finally:
        s.close()


def main(args):
    os.umask(0o077)
    need(not sys.flags.optimize and os.geteuid() != 0)
    cmd, *rest = args
    if cmd == 'init':
        init(BASE, *map(int, rest)); return
    if cmd == 'manual':
        need(bool(rest)); manual(rest); return
    s = State()
    try:
        if cmd == 'begin':
            fd, step, sha = rest
            s.begin(int(fd), step, sha, os.environ.get(RESUME_ENV)); return
        if cmd == 'finish':
            fd, step = rest
            s.finish(int(fd), step); return
        if cmd == 'status':
            # Read-only, atomic file replacement makes the marker safe to inspect.
            print(json.dumps(s.marker(), sort_keys=True)); return
        if cmd == 'resolve':
            # Explicit operator action AFTER existing verified rollback/reconciliation.
            step, confirmation = rest
            need(confirmation == 'VERIFIED_ROLLBACK_OR_RECONCILIATION')
            with s.lock() as fd:
                s.finish(fd, step)
            print('RESULT=PASS_STEP_COORDINATION_RESOLVED'); return
        raise RuntimeError('unknown coordination operation')
    finally:
        s.close()


if __name__ == '__main__':
    try:
        main(sys.argv[1:])
    except Exception:
        print('RESULT=STOP_BACKUP_COORDINATION', file=sys.stderr, flush=True)
        raise SystemExit(75)
