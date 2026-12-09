#!/usr/bin/env python3
"""Offline candidate. Intentionally no live entrypoint; test via fixtures."""
import hashlib,json,os,re,shlex,subprocess,tempfile,datetime,secrets,fcntl,stat,sys
from pathlib import Path
RECOVERY='9386FF46A9358BCFF12079E59FAB2407ADBC6BDB'
SUB='72026FF0D39F979A9E095F33CC1604C185A29115'
LIMIT=512*1024*1024
SSH=['ssh','-T','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','ConnectTimeout=8','-o','ServerAliveInterval=15','-o','ServerAliveCountMax=3']
IDENTITY='''from app.db.session import engine
import re
u=engine.url
assert u.host=='postgres' and (u.port or 5432)==5432
assert re.fullmatch(r'[A-Za-z0-9_]+',u.database or '') and re.fullmatch(r'[A-Za-z0-9_]+',u.username or '')
print(u.database, u.username)
'''
def remote(host,script): return SSH+[host,script]
def run(cmd,**kwargs): return subprocess.run(cmd,check=True,stderr=subprocess.DEVNULL,**kwargs)
def g(home,*args): return ['gpg','--no-options','--homedir',str(home),'--batch','--no-tty',*args]
def keys(home,secret=False):
    data=run(g(home,'--with-colons','--list-secret-keys' if secret else '--list-keys'),stdout=subprocess.PIPE).stdout.decode()
    return [l.split(':') for l in data.splitlines()]
def fingerprint(rows,kind):
    return [rows[i+1][9] for i,r in enumerate(rows[:-1]) if r[0]==kind and rows[i+1][0]=='fpr']
def prepare(home,pub,recovery=RECOVERY,sub=SUB):
    run(g(home,'--import',str(pub)),stdout=subprocess.DEVNULL)
    rows=keys(home)
    assert fingerprint(rows,'pub')==[recovery] and fingerprint(rows,'sub')==[sub]
    assert not fingerprint(keys(home,True),'sec')
    assert any(r[0]=='sub' and 'e' in r[11] and r[1] not in 'redi' and not r[6] for r in rows)
    run(g(home,'--pinentry-mode','loopback','--passphrase','','--quick-generate-key','DR2A transient verification','ed25519','cert','1d'),stdout=subprocess.DEVNULL)
    e,=fingerprint(keys(home,True),'sec')
    run(g(home,'--pinentry-mode','loopback','--passphrase','','--quick-add-key',e,'cv25519','encr','1d'),stdout=subprocess.DEVNULL)
    es,=fingerprint(keys(home,True),'ssb')
    return es

def pump(source,sink):
    h=hashlib.sha256(); n=0
    while True:
        block=source.read(256*1024)
        if not block: break
        n+=len(block); assert n<=LIMIT,'stream limit'
        h.update(block)
        if sink is not None: sink.write(block)
    assert n>0,'empty stream'
    return h.hexdigest()

def encrypt(home,producer,dest,verify_sub,recovery_sub=SUB):
    with subprocess.Popen(producer,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL) as p, subprocess.Popen(g(home,'--trust-model','always','--no-encrypt-to','--recipient',recovery_sub+'!','--recipient',verify_sub+'!','--compress-algo','none','--output',str(dest),'--encrypt'),stdin=subprocess.PIPE,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL) as q:
        try:
            digest=pump(p.stdout,q.stdin); q.stdin.close(); assert p.wait()==0 and q.wait()==0,'producer/encrypt failure'
        except BaseException:
            p.kill(); q.kill(); raise
    assert 0<dest.stat().st_size<=LIMIT
    return digest

def verify(home,artifact,expected,parser=None):
    with subprocess.Popen(g(home,'--decrypt',str(artifact)),stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL) as p:
        q=None
        try:
            if parser: q=subprocess.Popen(parser,stdin=subprocess.PIPE,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            digest=pump(p.stdout,q.stdin if q else None)
            if q: q.stdin.close(); assert q.wait()==0,'archive parse'
            assert p.wait()==0 and digest==expected,'decrypt/digest'
        except BaseException:
            p.kill()
            if q: q.kill(); q.wait()
            raise

def database_commands():
    prefix='cd /opt/wg-access && '
    ident=run(remote('vm121',prefix+'docker compose exec -T backend python -c '+shlex.quote(IDENTITY)),stdin=subprocess.DEVNULL,stdout=subprocess.PIPE).stdout.decode().split()
    assert len(ident)==2 and all(re.fullmatch(r'[A-Za-z0-9_]+',x) for x in ident)
    name,user=ident
    def pg(code,*args): return remote('vm121',prefix+'docker compose exec -T postgres sh -c '+shlex.quote(code)+' sh '+shlex.join(args))
    gate=pg('test "$POSTGRES_USER" = "$1"',user); run(gate,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL)
    query=pg('exec psql -X -At -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$1" -c "SHOW server_version" -c "SELECT version_num FROM alembic_version"',name)
    lines=run(query,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE).stdout.decode().splitlines(); assert len(lines)==2
    version=lines[0].split()[0]; head=lines[1]; assert re.fullmatch(r'16\.\d+',version) and re.fullmatch(r'[A-Za-z0-9_]{1,64}',head)
    return version,head,pg('exec pg_dump -U "$POSTGRES_USER" -d "$1" -Fc',name),pg('exec pg_dumpall -U "$POSTGRES_USER" --globals-only'),pg('rc=0; pg_restore --exit-on-error --file=/dev/null || rc=$?; cat >/dev/null || exit $?; exit "$rc"')

def metadata(paths,version,head,now=None):
    now=now or datetime.datetime.now(datetime.timezone.utc)
    data=dict(run=now.strftime('%Y%m%dT%H%M%SZ')+'-'+secrets.token_hex(8),started_utc=now.strftime('%Y-%m-%dT%H:%M:%SZ'),database_version=version,schema_head=head,recovery_fpr=RECOVERY,verification='full-stream-parse-and-roundtrip',files={})
    for path in paths:
        with path.open('rb') as f: digest=hashlib.file_digest(f,'sha256').hexdigest()
        data['files'][path.name]={'size':path.stat().st_size,'sha256':digest}
    return data

def publish(meta,paths,cmd):
    with subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL) as p:
        try:
            p.stdin.write(json.dumps(meta).encode()+b'\n')
            for path in paths:
                with path.open('rb') as f: pump(f,p.stdin)
            p.stdin.close(); result=p.stdout.read(4096); assert p.wait()==0 and result==b'RESULT=PASS_DR2A_USB_PUBLISHED\n','publication failure'
        except BaseException: p.kill(); raise

def capture(home, stage, pub, commands, publish_cmd, recovery=RECOVERY, sub=SUB):
    start=datetime.datetime.now(datetime.timezone.utc)
    version,head,db,globals_,parser=commands
    es=prepare(home,pub,recovery,sub)
    paths=[stage/'database.gpg',stage/'globals.gpg']
    for path,producer,parse in zip(paths,(db,globals_),(parser,None)):
        d=encrypt(home,producer,path,es,sub)
        verify(home,path,d,parse)
    meta=metadata(paths,version,head,start)
    publish(meta,paths,publish_cmd)
    return meta['run']

# Integration candidate, not an installed production command. Outer supervised timeout,
# source installation, storage capacity and lifecycle gates belong to the production STEP.
def production_capture():
    assert not sys.flags.optimize and os.geteuid()!=0
    assert subprocess.check_output(['id','-un'],text=True).strip()=='ops'
    base=Path('/opt/router-ops')
    state=base/'state'/'dr2a-postgres'
    st=state.lstat(); assert stat.S_ISDIR(st.st_mode) and st.st_uid==os.geteuid() and stat.S_IMODE(st.st_mode)==0o700
    assert subprocess.check_output(['stat','-f','-c','%T','/dev/shm'],text=True).strip()=='tmpfs'
    os.umask(0o077)
    fd=os.open(state/'worker.lock',os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
    try:
        st=os.fstat(fd); assert stat.S_ISREG(st.st_mode) and st.st_uid==os.geteuid() and stat.S_IMODE(st.st_mode)==0o600 and st.st_nlink==1
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        cap=os.statvfs(state); assert cap.f_bavail*cap.f_frsize>=2*LIMIT+1024**3
        source=Path(__file__).parent
        receive=(source/'receiver.py').read_text()
        # Fixed, quoted receiver code; binary stdin is reserved for ciphertext protocol.
        cmd=remote('pve-mgts','timeout --signal=TERM --kill-after=10s 600s python3 -c '+shlex.quote(receive))
        with tempfile.TemporaryDirectory(prefix='dr2a-',dir='/dev/shm') as home, tempfile.TemporaryDirectory(prefix='.cipher-',dir=state) as stage:
            try:
                result=capture(Path(home),Path(stage),source/'MGTS_DR_Recovery_PUBLIC.asc',database_commands(),cmd)
            finally:
                subprocess.run(['gpgconf','--homedir',home,'--kill','all'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10,check=True)
        print('BACKUP_ID='+result)
        print('RESULT=PASS_DR2A_CAPTURE')
    finally: os.close(fd)

# No CLI entry: do not call production_capture outside the reviewed STEP.

