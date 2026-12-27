#!/usr/bin/env python3
"""Read only PVE NIC counters over one SSH stream. Private bounded minute history."""
import argparse
import json
import math
import os
import select
import shlex
import sqlite3
import subprocess
import time
from pathlib import Path

NICS = {"enp14s0": "vmbr0", "eno1": None}
STATE = Path("/opt/router-ops/state/cm1")
RETENTION_SECONDS = 30 * 86400
REMOTE = r'''
import json, time
from pathlib import Path
base = Path('/sys/class/net')
names = ('enp14s0', 'eno1')
def read(p):
    try:
        return p.read_text().strip()
    except OSError:
        return None
def num(p):
    try: return int(read(p))
    except (TypeError, ValueError): return None
def nic(name):
    p = base / name
    m = p / 'master'
    return dict(physical=(p/'device').exists(),
        master=m.resolve().name if m.is_symlink() else None,
        carrier=num(p/'carrier'), speed=num(p/'speed'), duplex=read(p/'duplex'),
        rx=num(p/'statistics/rx_bytes'), tx=num(p/'statistics/tx_bytes'))
while True:
    print(json.dumps(dict(utc=time.time_ns(), mono=time.monotonic_ns(),
                         nics={n:nic(n) for n in names}), separators=(',',':')), flush=True)
    time.sleep(5)
'''

def valid_nic(nic, name):
    return (isinstance(nic, dict) and nic.get("physical") is True
            and nic.get("master") == NICS[name] and
            nic.get("carrier") == 1 and nic.get("duplex") == "full"
            and type(nic.get("speed")) is int and 0 < nic["speed"] <= 1000000
            and all(type(nic.get(k)) is int and 0 <= nic[k] < 2**64 for k in ("rx","tx")))

def interval(a, b, name):
    """A rate sample, never across reset, gap, role/link change or wall-clock step."""
    try:
        elapsed = (b["mono"] - a["mono"]) / 1e9
        start, end = a["utc"]/1e9, b["utc"]/1e9
        x,y = a["nics"][name], b["nics"][name]
        if not (4 <= elapsed <= 8 and end > start and abs(end-start-elapsed) <= 0.5
                and valid_nic(x,name) and valid_nic(y,name) and x["speed"] == y["speed"]):
            return None
        dr,dt = y["rx"]-x["rx"],y["tx"]-x["tx"]
        if min(dr,dt)<0:
            return None
        rx,tx = dr*8/elapsed/1e6,dt*8/elapsed/1e6
        # A driver's accounting/offload can make small excursions beyond line speed;
        # obviously impossible rate is unknown, never clipped to a healthy zero.
        if max(rx,tx) > y["speed"]*1.10:
            return None
        return start,end,rx,tx,y["speed"]
    except (KeyError,TypeError,ValueError,OverflowError):
        return None

class Minute:
    def __init__(self):
        self.coverage=0.0
        self.rx_total=self.tx_total=self.rx_peak=self.tx_peak=0.0
        self.count=0
        self.speeds=set()
    def add(self, seconds, rx, tx, speed):
        self.coverage+=seconds
        self.rx_total+=seconds*rx
        self.tx_total+=seconds*tx
        self.rx_peak=max(self.rx_peak,rx)
        self.tx_peak=max(self.tx_peak,tx)
        self.count+=1
        self.speeds.add(speed)
    def row(self,bucket,name):
        return (bucket,name,round(min(self.coverage,60),3),self.count,
                round(self.rx_total/self.coverage,3),round(self.tx_total/self.coverage,3),
                round(self.rx_peak,3),round(self.tx_peak,3),
                next(iter(self.speeds)) if len(self.speeds)==1 else None)

def init_db(path):
    conn=sqlite3.connect(path,timeout=10)
    conn.execute("PRAGMA journal_mode=DELETE")
    conn.execute("""CREATE TABLE IF NOT EXISTS minute (
      bucket_utc INTEGER NOT NULL, nic TEXT NOT NULL, covered_seconds REAL NOT NULL,
      samples INTEGER NOT NULL, rx_avg_mbps REAL NOT NULL, tx_avg_mbps REAL NOT NULL,
      rx_peak_mbps REAL NOT NULL, tx_peak_mbps REAL NOT NULL, link_mbps INTEGER,
      PRIMARY KEY(bucket_utc,nic)
    ) WITHOUT ROWID""")
    conn.commit()
    return conn

class Collector:
    def __init__(self,conn):
        self.conn=conn
        self.previous=None
        self.pending={}
    def accept(self,b):
        if (not isinstance(b,dict) or type(b.get("utc")) is not int
            or type(b.get("mono")) is not int or not isinstance(b.get("nics"),dict)
            or set(b["nics"])!=set(NICS)):
            raise ValueError("invalid sample shape")
        if self.previous is not None:
            a=self.previous
            if b["utc"] <= a["utc"] or b["mono"] <= a["mono"]:
                # Discontinuous clock: discard unclosed buckets rather than double count.
                self.pending.clear()
            else:
                for name in NICS:
                    v=interval(a,b,name)
                    if v is None:
                        continue
                    start,end,rx,tx,speed=v
                    for bucket in range(int(start)//60*60,int(end)//60*60+1,60):
                        overlap=min(end,bucket+60)-max(start,bucket)
                        if overlap>0:
                            self.pending.setdefault((bucket,name),Minute()).add(overlap,rx,tx,speed)
        self.previous=b
        current=b["utc"]//(60*10**9)*60
        ready=[k for k in self.pending if k[0]<current]
        if ready:
            with self.conn:
                self.conn.executemany("INSERT OR IGNORE INTO minute VALUES (?,?,?,?,?,?,?,?,?)",
                                     (self.pending[k].row(*k) for k in ready))
                self.conn.execute("DELETE FROM minute WHERE bucket_utc < ?", (current-RETENTION_SECONDS,))
            for k in ready: del self.pending[k]
            print("CM1_CLOSED_MINUTE=PASS",flush=True)

def samples(proc):
    """Bounded input and no hung SSH stream on loss of remote execution."""
    fd=proc.stdout.fileno()
    pending=b""
    while True:
        readable,_,_=select.select([fd],[],[],20)
        if not readable: raise TimeoutError("sample timeout")
        data=os.read(fd,4096)
        if not data: raise EOFError("sample stream closed")
        pending+=data
        while b"\n" in pending:
            line,pending=pending.split(b"\n",1)
            if len(line)>2048: raise ValueError("sample too long")
            yield json.loads(line)
        if len(pending)>2048: raise ValueError("sample too long")

def run():
    os.umask(0o077)
    conn=init_db(STATE/"minute.sqlite3")
    collector=Collector(conn)
    cmd=["ssh","-n","-T","-o","BatchMode=yes","-o","StrictHostKeyChecking=yes",
         "-o","ConnectTimeout=8","-o","ServerAliveInterval=15","-o","ServerAliveCountMax=2",
         "pve-mgts","python3 -E -B -u -c "+shlex.quote(REMOTE)]
    proc=subprocess.Popen(cmd,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
    try:
        for record in samples(proc):
            # Reject remote time outside normal host clock agreement; no false dates.
            if type(record.get("utc")) is not int or abs(record["utc"]/1e9-time.time())>15:
                raise ValueError("remote clock or sample latency")
            collector.accept(record)
    except (EOFError,TimeoutError,ValueError,OSError) as exc:
        print("CM1_STREAM_RESTART="+type(exc).__name__,flush=True)
        return 1
    finally:
        proc.terminate()
        try: proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill();proc.wait()
        conn.close()
    return 1

def self_test():
    base=1800000000
    def make(sec,rx,tx,**overrides):
        n=dict(physical=True,master="vmbr0",carrier=1,speed=1000,duplex="full",rx=rx,tx=tx)
        n.update(overrides)
        return {"utc":int((base+sec)*1e9),"mono":int(sec*1e9),
                "nics":{"enp14s0":n,"eno1":dict(n,master=None,rx=0,tx=0)}}
    a=make(0,0,0); b=make(5,6250000,12500000)
    assert interval(a,b,"enp14s0")[2:]==(10.0,20.0,1000)
    assert interval(b,make(10,0,0),"enp14s0") is None
    assert interval(a,make(20,1,1),"enp14s0") is None
    assert interval(a,make(5,1,1,carrier=0),"enp14s0") is None
    assert interval(a,make(5,1,1,master="vmbr1"),"enp14s0") is None
    assert interval(a,make(5,1,1,speed=100),"enp14s0") is None
    c=init_db(":memory:"); worker=Collector(c)
    for t in range(0,65,5):
        worker.accept(make(t,t*1250000,t*2500000))
    rows=c.execute("SELECT * FROM minute ORDER BY nic").fetchall()
    assert len(rows)==2 and rows[0][1]=="eno1" and rows[0][2]==60 and rows[0][4:8]==(0,0,0,0)
    assert rows[1][1]=="enp14s0" and rows[1][2:]==(60,12,10,20,10,20,1000)
    # A missing 20s interval remains absent, not a 0-Mbps observation.
    c=init_db(":memory:"); worker=Collector(c)
    for t in (0,5,25,30,35,40,45,50,55,60):
        worker.accept(make(t,t*1250000,t*2500000))
    row=c.execute("SELECT * FROM minute WHERE nic='enp14s0'").fetchone()
    assert row[2]==40 and row[4]==10
    # Interval spanning minute boundary: split coverage, do not double count bytes.
    c=init_db(":memory:"); worker=Collector(c)
    for t in (58,63,68,73,78,83,88,93,98,103,108,113,118,123):
        worker.accept(make(t,t*1250000,t*2500000))
    rows=c.execute("SELECT * FROM minute WHERE nic='enp14s0' ORDER BY bucket_utc").fetchall()
    assert [r[2] for r in rows]==[2,60] and all(r[4]==10 for r in rows)
    print("RESULT=PASS_CM1_COLLECTOR_SELF_TEST")

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--self-test",action="store_true")
    args=p.parse_args()
    if args.self_test:
        self_test()
        return 0
    return run()

if __name__=="__main__":
    raise SystemExit(main())
