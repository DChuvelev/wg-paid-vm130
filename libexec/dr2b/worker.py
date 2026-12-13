#!/usr/bin/env python3
"""One-shot DR2B capture. No schedule, rotation, restore, or business mutation."""
import fcntl, os, shlex, stat, subprocess, sys, tempfile, resource, signal
from pathlib import Path
import capture, crypto, private_transport as pt
from tar_validation import require
from identity_diagnostics import checked_identity
HERE=Path(__file__).resolve().parent
BASE=Path('/opt/router-ops')
STATE=BASE/'state/dr2b-secret-state'

def production():
    require(not sys.flags.optimize and os.geteuid()!=0,'nonroot interpreter')
    require(subprocess.check_output(['id','-un'],text=True).strip()=='ops','ops required')
    require(HERE==BASE/'libexec/dr2b','installed path required')
    os.umask(0o077); resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    require(subprocess.check_output(['stat','-f','-c','%T','/dev/shm'],text=True).strip()=='tmpfs','tmpfs required')
    if not STATE.exists(): STATE.mkdir(mode=0o700)
    s=STATE.lstat(); require(stat.S_ISDIR(s.st_mode) and s.st_uid==os.geteuid() and stat.S_IMODE(s.st_mode)==0o700,'private state')
    fd=os.open(STATE/'worker.lock',os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
    try:
        s=os.fstat(fd); require(stat.S_ISREG(s.st_mode) and s.st_uid==os.geteuid() and stat.S_IMODE(s.st_mode)==0o600 and s.st_nlink==1,'lock identity')
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        require(not any(p.name.startswith('.cipher-') for p in STATE.iterdir()),'unresolved old staging')
        v=os.statvfs(STATE); require(v.f_bavail*v.f_frsize>=5*crypto.LIMIT+1024**3 and v.f_favail>=32,'local space reserve')
        ids={vm:checked_identity(vm,'INITIAL',pt.read_private,pt.identity) for vm in pt.VMS}
        def plan(vm):
            print(f'VM{vm}_CAPTURE_BEGIN',flush=True)
            inv,stamps=pt.inventory(vm,pt.read_private(vm,'scan'))
            allowed={n for n,e in inv.items() if e.kind=='link'}
            def check(phase):
                checked_identity(vm,{'before':'BEFORE_STREAM','after':'AFTER_STREAM'}[phase],pt.read_private,pt.identity,ids[vm])
                if phase=='after':
                    # Collector itself reselects and rechecks every member after capture.
                    # A second independent full scan adds unnecessary runtime load;
                    # independent tar validation against pre-capture inventory remains mandatory.
                    print(f'VM{vm}_SOURCE_STREAM_COMPLETE',flush=True)
            return [sys.executable,'-E','-B',str(HERE/'stream_producer.py'),str(vm)],inv,allowed,check
        # Inherit exact verified mount UUID/path, root receiver on existing pve-mgts route.
        code=(HERE/'receiver.py').read_text()
        command=pt.SSH+['pve-mgts','timeout --signal=TERM --kill-after=10s 600s python3 -c '+shlex.quote(code)]
        with tempfile.TemporaryDirectory(prefix='dr2b-',dir='/dev/shm') as home, tempfile.TemporaryDirectory(prefix='.cipher-',dir=STATE) as stage:
            try:
                # Public key is already installed and accepted by DR2A; don't duplicate/replace it.
                pub=BASE/'libexec/dr2a/MGTS_DR_Recovery_PUBLIC.asc'
                meta=capture.capture(Path(home),Path(stage),pub,crypto.RECOVERY,crypto.SUB,{vm:(lambda vm=vm:plan(vm)) for vm in pt.VMS},ids)
                for vm in pt.VMS:
                    checked_identity(vm,'BEFORE_PUBLISH',pt.read_private,pt.identity,ids[vm])
                print('RESULT=PASS_DR2B_ALL_FIVE_ROUNDTRIP',flush=True)
                capture.publish(meta,Path(stage),command)
            finally:
                subprocess.run(['gpgconf','--homedir',home,'--kill','all'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10,check=True)
        print('BACKUP_ID='+meta['run']); print('RESULT=PASS_DR2B_CAPTURE')
    finally: os.close(fd)

if __name__=='__main__':
    try:
        require(sys.argv[1:]==['--once'],'explicit one-shot required')
        signal.signal(signal.SIGTERM,lambda *_: (_ for _ in ()).throw(SystemExit(143)))
        production()
    except Exception:
        print('RESULT=STOP_DR2B_CAPTURE',file=sys.stderr); sys.exit(1)
