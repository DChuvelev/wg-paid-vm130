#!/usr/bin/env python3
"""Proxmox-side ciphertext-only receiver. No restore, no rotation."""
import fcntl, hashlib, json, os, re, secrets, shutil, stat, subprocess, sys
from pathlib import Path
MOUNT='/mnt/mgts-rescue'
UUID='47e19842-39b8-4086-89f2-9f9b06b808b3'
NAMES=('database.gpg','globals.gpg')
LIMIT=512*1024*1024
DIRFLAGS=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW

def mount_identity(fd):
    p=subprocess.run(['findmnt','-rn','-M',MOUNT,'-o','UUID,MAJ:MIN,FSTYPE'],capture_output=True,text=True,check=True)
    dev=os.fstat(fd).st_dev
    assert p.stdout.split()==[UUID,f'{os.major(dev)}:{os.minor(dev)}','ext4'], 'mount identity'
    assert os.path.ismount(MOUNT) and os.stat(MOUNT).st_dev==dev, 'mount changed'

def private_dir(fd):
    st=os.fstat(fd)
    assert stat.S_ISDIR(st.st_mode) and st.st_uid==os.geteuid() and stat.S_IMODE(st.st_mode)==0o700, 'private dir'

def receive(stream, rootfd, guard):
    guard(rootfd)
    line=stream.readline(16385)
    assert line.endswith(b'\n') and len(line)<=16384, 'header bound'
    meta=json.loads(line)
    assert set(meta)=={'run','started_utc','database_version','schema_head','recovery_fpr','files','verification'}, 'metadata schema'
    run=meta['run']; assert re.fullmatch(r'\d{8}T\d{6}Z-[a-f0-9]{16}',run), 'run id'
    assert re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ',meta['started_utc'])
    assert re.fullmatch(r'16\.\d+',meta['database_version'])
    assert re.fullmatch(r'[A-Za-z0-9_]{1,64}',meta['schema_head'])
    assert meta['recovery_fpr']=='9386FF46A9358BCFF12079E59FAB2407ADBC6BDB'
    assert meta['verification']=='full-stream-parse-and-roundtrip'
    assert set(meta['files'])==set(NAMES)
    total=0
    for n in NAMES:
        f=meta['files'][n]; assert set(f)=={'size','sha256'} and type(f['size']) is int and 0<f['size']<=LIMIT
        assert re.fullmatch(r'[a-f0-9]{64}',f['sha256']); total+=f['size']
    v=os.fstatvfs(rootfd); assert v.f_bavail*v.f_frsize>=total+1024**3 and v.f_favail>=16, 'space reserve'
    try: os.mkdir('dr2a-postgres',0o700,dir_fd=rootfd)
    except FileExistsError: pass
    parent=os.open('dr2a-postgres',DIRFLAGS,dir_fd=rootfd)
    try:
        private_dir(parent)
        assert os.fstat(parent).st_dev==os.fstat(rootfd).st_dev
        lock=os.open('.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600,dir_fd=parent)
        try:
            st=os.fstat(lock); assert stat.S_ISREG(st.st_mode) and st.st_uid==os.geteuid() and stat.S_IMODE(st.st_mode)==0o600 and st.st_nlink==1
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            # Refuse stale partials rather than delete unknown material.
            assert not any(n.startswith('.partial-') for n in os.listdir(parent)), 'stale staging'
            assert run not in os.listdir(parent), 'already exists'
            stage='.partial-'+secrets.token_hex(16)
            os.mkdir(stage,0o700,dir_fd=parent)
            sfd=os.open(stage,DIRFLAGS,dir_fd=parent)
            published=False
            try:
                for n in NAMES:
                    f=meta['files'][n]; remaining=f['size']; h=hashlib.sha256()
                    with os.fdopen(os.open(n,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=sfd),'wb') as out:
                        while remaining:
                            block=stream.read(min(remaining,1024*1024)); assert block,'truncated transfer'
                            remaining-=len(block); h.update(block); out.write(block)
                        out.flush(); os.fsync(out.fileno())
                    assert h.hexdigest()==f['sha256'],'transfer hash'
                    with os.fdopen(os.open(n,os.O_RDONLY|os.O_NOFOLLOW,dir_fd=sfd),'rb') as inp:
                        actual=hashlib.file_digest(inp,'sha256').hexdigest()
                    assert actual==f['sha256'],'readback hash'
                assert stream.read(1)==b'','unexpected trailing data'
                with os.fdopen(os.open('manifest.json',os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=sfd),'wb') as out:
                    out.write(json.dumps(meta,sort_keys=True,indent=2).encode()+b'\n'); out.flush(); os.fsync(out.fileno())
                os.fsync(sfd); guard(rootfd)
                assert run not in os.listdir(parent),'run exists'
                os.rename(stage,run,src_dir_fd=parent,dst_dir_fd=parent); published=True
                os.fsync(parent); os.fsync(rootfd)
            finally:
                if not published:
                    for n in os.listdir(sfd): os.unlink(n,dir_fd=sfd)
                    os.rmdir(stage,dir_fd=parent)
                os.close(sfd)
        finally: os.close(lock)
    finally: os.close(parent)
    return 'RESULT=PASS_DR2A_USB_PUBLISHED'

def main():
    assert os.geteuid()==0 and not sys.flags.optimize
    os.umask(0o077)
    fd=os.open(MOUNT,DIRFLAGS)
    try: print(receive(sys.stdin.buffer,fd,mount_identity))
    finally: os.close(fd)
if __name__=='__main__':
    try: main()
    except Exception:
        print('RESULT=STOP_DR2A_USB_RECEIVER',file=sys.stderr); sys.exit(1)
