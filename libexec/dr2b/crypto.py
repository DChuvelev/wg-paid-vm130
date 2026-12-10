"""Exact crypto primitives retained from DR2A worker (VM130 77a62924d3c5). No live entrypoint."""
import hashlib, subprocess, sys
from pathlib import Path
RECOVERY='9386FF46A9358BCFF12079E59FAB2407ADBC6BDB'
SUB='72026FF0D39F979A9E095F33CC1604C185A29115'
LIMIT=512*1024*1024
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

