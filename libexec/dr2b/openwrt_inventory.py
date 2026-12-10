"""Parse bounded private inventory records produced by the OpenWrt collector."""
import re
from tar_validation import Entry, require, canonical, LIMIT

def parse(raw):
    require(len(raw)<=8*1024*1024,'inventory bytes limit')
    out={}; stamps={}; total=0
    for line in raw.decode('ascii','strict').splitlines():
        parts=line.split('\t'); require(len(parts)==12,'inventory record shape')
        name,kind,mode,uid,gid,size,mtime,ino,dev,ctime,nlink,extra=parts
        require(canonical(name)==name and name not in out,'inventory path')
        require(re.fullmatch(r'[0-7]{1,4}',mode) is not None,'inventory mode')
        require(all(re.fullmatch(r'[0-9]+',v) for v in (uid,gid,size,mtime,ino,dev,ctime,nlink)),'inventory metadata')
        m,u,g,s,t= int(mode,8),int(uid),int(gid),int(size),int(mtime)
        if kind=='file':
            require(re.fullmatch('[a-f0-9]{64}',extra) is not None and nlink=='1','file digest')
            out[name]=Entry(kind,m,u,g,s,t,extra); total+=s
        elif kind=='dir':
            require(extra=='-','directory metadata'); out[name]=Entry(kind,m,u,g,mtime=t)
        elif kind=='link': out[name]=Entry(kind,m,u,g,mtime=t,link=extra)
        else: require(False,'inventory kind')
        stamps[name]=tuple(parts[2:11])
        require(len(out)<=12000 and total+len(out)*1024<LIMIT,'inventory bounds')
    require(out,'empty inventory')
    return out,stamps
