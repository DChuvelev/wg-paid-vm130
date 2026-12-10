"""Internal producer: remote script input, private archive stdout, sanitized failure."""
import subprocess,sys
from pathlib import Path
import private_transport as pt
import openwrt_stream

def produce(command, payload, output, is_openwrt):
    with subprocess.Popen(command,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL) as p:
        try:
            p.stdin.write(payload); p.stdin.close()
            if is_openwrt: openwrt_stream.normalize(p.stdout,output)
            else:
                while True:
                    b=p.stdout.read(256*1024)
                    if not b: break
                    output.write(b)
            output.flush()
            if p.wait()!=0: raise RuntimeError('source stream failed')
        except BaseException:
            if p.poll() is None: p.kill()
            p.wait(); raise

def main():
    if len(sys.argv)!=2 or not sys.argv[1].isdigit(): raise RuntimeError('internal invocation')
    vm=int(sys.argv[1]); produce(pt.route(vm,'tar'),pt.payload(vm,'tar'),sys.stdout.buffer,vm in pt.IP)

if __name__=='__main__':
    try: main()
    except Exception:
        print('RESULT=STOP_DR2B_PRIVATE_PRODUCER',file=sys.stderr); sys.exit(1)
