#!/usr/bin/env python3
"""Daily encrypted Proxmox configuration backup. No host configuration mutation."""
import datetime
import hashlib
import os
import secrets
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

BASE = Path(__file__).resolve().parents[2]
SSH = ['ssh', '-T', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes',
       '-o', 'ConnectTimeout=8', '-o', 'ServerAliveInterval=15',
       '-o', 'ServerAliveCountMax=3', 'pve-mgts']
COLLECTOR = r'''
import os, sqlite3, tempfile, subprocess, shutil
from pathlib import Path
os.umask(0o077)
assert os.geteuid() == 0
assert subprocess.check_output(['hostname'], text=True).strip() == 'pve-wg-paid'
assert subprocess.check_output(['findmnt','-rn','-o','FSTYPE','--target','/run'],text=True).strip() == 'tmpfs'
required = ''' + repr('''etc/pve etc/network etc/hosts etc/hostname etc/resolv.conf etc/fstab etc/default/grub etc/kernel etc/modules etc/modules-load.d etc/modprobe.d etc/sysctl.d etc/systemd/system etc/cron.d etc/apt etc/ssh root/.ssh root/dr2c var/lib/burime-snippets'''.split()) + r'''
optional = ''' + repr('''etc/crypttab etc/default/grub.d etc/default/pveproxy etc/default/pvedaemon etc/udev/rules.d etc/iptables etc/nftables.conf etc/sysctl.conf etc/passwd etc/group etc/shadow etc/gshadow'''.split()) + r'''
assert all(os.path.lexists('/'+p) for p in required)
paths = required + [p for p in optional if os.path.lexists('/'+p)]
with tempfile.TemporaryDirectory(prefix='dr2d-',dir='/run') as tmp:
    d=Path(tmp)
    source=sqlite3.connect('file:/var/lib/pve-cluster/config.db?mode=ro',uri=True,timeout=10)
    dest=sqlite3.connect(str(d/'config.db'))
    try:
        source.backup(dest)
        assert dest.execute('PRAGMA integrity_check').fetchall()==[('ok',)]
    finally:
        dest.close(); source.close()
    shutil.copyfile('/etc/resolv.conf',d/'resolv.conf.resolved')
    commands=[['pveversion','-v'],['dpkg-query','-W'],['qm','list'],['pvesm','status'],['lsblk','-J','-o','NAME,SIZE,TYPE,FSTYPE,UUID,MOUNTPOINTS'],['ip','-brief','address'],['ip','route','show','table','all'],['ip','rule','show']]
    with (d/'host-inventory.txt').open('wb') as out:
        for cmd in commands:
            out.write(('\n===== '+' '.join(cmd)+' =====\n').encode());out.flush()
            subprocess.run(cmd,stdout=out,stderr=subprocess.DEVNULL,check=True)
    if shutil.which('efibootmgr'):
        with (d/'uefi-inventory.txt').open('wb') as out:
            subprocess.run(['efibootmgr','-v'],stdout=out,stderr=subprocess.DEVNULL,check=True)
    extras=sorted(p.name for p in d.iterdir())
    subprocess.run(['tar','--numeric-owner','--acls','--xattrs','--exclude=etc/pve/.rrd','--exclude=etc/pve/.version','--exclude=etc/pve/.members','--exclude=etc/pve/.vmlist','--exclude=etc/pve/.clusterlog','-czf','-','-C','/',*paths,'-C',tmp,*extras],check=True)
'''
VALIDATOR = r'''
import sys,gzip,tarfile
required={'config.db','host-inventory.txt','resolv.conf.resolved','etc/pve/storage.cfg','etc/network/interfaces','etc/fstab','root/dr2c/auto.key'}
required.update('etc/pve/nodes/pve-wg-paid/qemu-server/'+str(vm)+'.conf' for vm in (100,101,102,103,105,121,130,140,150))
found=set()
with gzip.GzipFile(fileobj=sys.stdin.buffer) as g:
    with tarfile.open(fileobj=g,mode='r|') as archive:
        for member in archive:
            if member.isfile():
                found.add(member.name)
                stream=archive.extractfile(member)
                while stream.read(1024*1024): pass
    while g.read(1024*1024): pass
assert required <= found
'''
PUBLISHER = r'''
import os,sys,stat,hashlib,tempfile,subprocess,shutil,re
from pathlib import Path
os.umask(0o077)
BASE='/mnt/mgts-rescue'
UUID='47e19842-39b8-4086-89f2-9f9b06b808b3'
NAME='host-config.tar.gz.gpg'
PATTERN=r'[0-9]{8}T[0-9]{6}Z-[0-9a-f]{16}'

def guard():
    actual=subprocess.check_output(['findmnt','-rn','-o','UUID','--mountpoint',BASE],text=True).strip()
    assert actual==UUID
    assert os.stat('.').st_dev==os.stat(BASE).st_dev

def fsync_dir(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY)
    try: os.fsync(fd)
    finally: os.close(fd)

def valid(path):
    s=path.lstat()
    if not stat.S_ISDIR(s.st_mode) or s.st_uid!=os.geteuid() or stat.S_IMODE(s.st_mode)!=0o700 or s.st_dev!=os.stat('.').st_dev: return False
    if {p.name for p in path.iterdir()}!={NAME,'SHA256SUMS'}: return False
    for p in (path/NAME,path/'SHA256SUMS'):
        s=p.lstat()
        if not stat.S_ISREG(s.st_mode) or s.st_uid!=os.geteuid() or s.st_nlink!=1 or stat.S_IMODE(s.st_mode)!=0o600: return False
    manifest=(path/'SHA256SUMS').read_bytes()
    if not re.fullmatch(rb'[0-9a-f]{64}  host-config\.tar\.gz\.gpg\n',manifest): return False
    with (path/NAME).open('rb') as f: return hashlib.file_digest(f,'sha256').hexdigest().encode()==manifest[:64]

def rotate(parent,final):
    guard()
    candidates=sorted(p for p in parent.iterdir() if re.fullmatch(PATTERN,p.name))
    verified=[p for p in candidates if valid(p)]
    assert final in verified
    # Keep the new copy regardless of clock skew, plus 29 newest other verified copies.
    keep={final,*[p for p in verified if p!=final][-29:]}
    removed=0
    for p in verified:
        if p not in keep:
            guard()
            assert valid(p)
            (p/NAME).unlink(); (p/'SHA256SUMS').unlink(); p.rmdir(); removed+=1
    fsync_dir(parent)
    return removed

def publish(run,expected,size,source):
    assert re.fullmatch(PATTERN,run) and re.fullmatch('[0-9a-f]{64}',expected) and 0<size<=512*1024*1024
    os.chdir(BASE);guard()
    v=os.statvfs('.');assert v.f_bavail*v.f_frsize>=size+1024**3
    parent=Path('dr2d-host-config')
    try: parent.mkdir(mode=0o700)
    except FileExistsError: pass
    s=parent.lstat()
    assert stat.S_ISDIR(s.st_mode) and s.st_uid==os.geteuid() and stat.S_IMODE(s.st_mode)==0o700 and s.st_dev==os.stat('.').st_dev
    final=parent/run;assert not os.path.lexists(final)
    stage=Path(tempfile.mkdtemp(prefix='.partial-',dir=parent))
    try:
        artifact=stage/NAME; h=hashlib.sha256(); remaining=size
        with artifact.open('xb') as out:
            while remaining:
                block=source.read(min(remaining,1024*1024));assert block
                remaining-=len(block);h.update(block);out.write(block)
            assert not source.read(1);out.flush();os.fsync(out.fileno())
        assert h.hexdigest()==expected
        with artifact.open('rb') as inp: assert hashlib.file_digest(inp,'sha256').hexdigest()==expected
        with (stage/'SHA256SUMS').open('x') as out:
            out.write(expected+'  '+NAME+'\n');out.flush();os.fsync(out.fileno())
        fsync_dir(stage);guard();assert not os.path.lexists(final);stage.rename(final);fsync_dir(parent)
    except BaseException:
        if stage.exists(): shutil.rmtree(stage)
        raise
    print('USB_SHA256_READBACK=PASS',flush=True)
    print('USB_ATOMIC_PUBLICATION=PASS',flush=True)
    print('BACKUP_ID='+run,flush=True)
    print('ROTATION_REMOVED='+str(rotate(parent,final)),flush=True)

if __name__=='__main__':
    assert os.geteuid()==0
    run,expected,size=sys.argv[1:]
    publish(run,expected,int(size),sys.stdin.buffer)
'''

def capture():
    sys.path.insert(0,str(BASE/'libexec/dr2b'))
    import crypto
    pub=BASE/'libexec/dr2a/MGTS_DR_Recovery_PUBLIC.asc'
    assert pub.is_file()
    assert subprocess.check_output(['findmnt','-rn','-o','FSTYPE','--target','/dev/shm'],text=True).strip()=='tmpfs'
    run=datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')+'-'+secrets.token_hex(8)
    with tempfile.TemporaryDirectory(prefix='dr2d-',dir='/dev/shm') as tmp:
        d=Path(tmp);home=d/'gpg';home.mkdir(mode=0o700);artifact=d/'host-config.tar.gz.gpg'
        try:
            print('DR2D_STAGE=prepare',flush=True); verifier=crypto.prepare(home,pub)
            print('DR2D_STAGE=capture',flush=True)
            digest=crypto.encrypt(home,SSH+['timeout 180s python3 -c '+shlex.quote(COLLECTOR)],artifact,verifier)
            print('DR2D_STAGE=verify',flush=True)
            crypto.verify(home,artifact,digest,[sys.executable,'-c',VALIDATOR])
            with artifact.open('rb') as f: sha=hashlib.file_digest(f,'sha256').hexdigest()
            size=artifact.stat().st_size
            print('ENCRYPTED_BYTES='+str(size),flush=True)
            command='timeout 180s python3 -c '+shlex.quote(PUBLISHER)+' '+shlex.join([run,sha,str(size)])
            print('DR2D_STAGE=publish',flush=True)
            with artifact.open('rb') as f: subprocess.run(SSH+[command],stdin=f,check=True,stderr=subprocess.DEVNULL)
        finally:
            subprocess.run(['gpgconf','--homedir',str(home),'--kill','all'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    print('RESULT=PASS_DR2D_HOST_CONFIG_BACKUP')

def main():
    os.umask(0o077)
    if sys.argv[1:]==['--self-test']:
        for source in (COLLECTOR,VALIDATOR,PUBLISHER): compile(source,'<embedded>','exec')
        print('RESULT=PASS_DR2D_SELF_TEST'); return
    if sys.argv[1:]!=['--capture'] or sys.flags.optimize or os.geteuid()==0: raise SystemExit(2)
    # Service invokes the existing coordinator; reject direct uncoordinated capture.
    sys.path.insert(0,str(BASE/'libexec'))
    import backup_coordination as coord
    state=coord.State()
    try: coord.inherited_fd(state,'backup')
    finally: state.close()
    capture()

if __name__=='__main__':
    try: main()
    except Exception:
        print('RESULT=STOP_DR2D_HOST_CONFIG_BACKUP',flush=True);sys.exit(1)
