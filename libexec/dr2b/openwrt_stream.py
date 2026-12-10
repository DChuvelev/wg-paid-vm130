"""Convert exact, framed private OpenWrt files into a tar stream on VM130.
No target tar options, no target path arguments, no plaintext staging.
"""
import hashlib, sys, tarfile
from tar_validation import BoundedReader, ZERO, require
from openwrt_inventory import parse

MARKER=b'DR2B_FILE_STREAM_V2\n'
END=b'DR2B_FILE_STREAM_END_V2\n'

def normalize(source, output):
    pre=bytearray()
    while True:
        line=source.readline(4097)
        require(line.endswith(b'\n') and len(line)<=4096,'private preamble framing')
        if line==MARKER: break
        pre.extend(line); require(len(pre)<=8*1024*1024,'private preamble bound')
    expected,_=parse(bytes(pre)); del pre
    reader=BoundedReader(source)
    for n,e in sorted(expected.items()):
        ti=tarfile.TarInfo(n); ti.mode=e.mode; ti.uid=e.uid; ti.gid=e.gid; ti.mtime=e.mtime; ti.size=e.size
        if e.kind=='dir': ti.type=tarfile.DIRTYPE
        elif e.kind=='link': ti.type=tarfile.SYMTYPE; ti.linkname=e.link
        else:
            header=b'FILE\t'+n.encode('ascii')+b'\n'
            require(reader.exact(len(header))==header,'wrong file frame')
        output.write(ti.tobuf(format=tarfile.GNU_FORMAT))
        if e.kind=='file':
            left=e.size; h=hashlib.sha256()
            while left:
                part=reader.exact(min(left,256*1024)); h.update(part); output.write(part); left-=len(part)
            require(h.hexdigest()==e.sha256,'source digest mismatch')
            output.write(b'\0'*((-e.size)%512))
    require(reader.exact(len(END))==END and not reader.read(1),'stream incomplete or trailing data')
    output.write(ZERO*2); output.flush()

if __name__=='__main__':
    try: normalize(sys.stdin.buffer,sys.stdout.buffer)
    except Exception:
        print('RESULT=STOP_DR2B_OPENWRT_STREAM',file=sys.stderr); sys.exit(1)
