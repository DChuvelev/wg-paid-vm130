"""Private source transport. Only the preflight orchestrator prints sanitized evidence.
The tar action is for a future encrypted parent process, never an operator command.
"""
import json, os, re, shlex, subprocess, sys
from pathlib import Path
from dataclasses import asdict
from tar_validation import Entry, require
import openwrt_inventory

# Fixed public categories only; never print paths, values or arbitrary stderr.
OPENWRT_SCAN_STOPS = frozenset(('ACTIVE_DIR', 'ACTIVE_LINK', 'ACTIVE_ROOT', 'ANCESTOR', 'AUX_AGE', 'AUX_EXTERNAL', 'AUX_MISSING', 'AUX_PATH', 'AUX_TABLE', 'BOUND', 'CHANGED', 'DIGEST', 'DIRECT_SOURCE_INCONSISTENT', 'DIRECT_WATCHER_INCONSISTENT', 'EMPTY_PATH', 'FIXTURE_ESCAPE', 'HARDLINK', 'HOST_KEYS', 'INVENTORY', 'INVENTORY_AFTER', 'KIND', 'LEAF_CHANGED', 'LEAF_CHANGED_AFTER', 'LEAF_FD_CHANGED', 'LEAF_FD_CHANGED_AFTER', 'LEAF_OPEN', 'LEAF_READ', 'LEAF_TYPE', 'MEMBERS_CHANGED', 'PATH', 'PATH_BOUND', 'PROVIDER_LINK', 'PROVIDER_MEMBER', 'PROVIDER_TYPE', 'RANKED_ALIAS', 'RANKED_LINK', 'RANKED_ROOT', 'REQUIRED_DIR', 'REQUIRED_FILE', 'REQUIRED_LINK', 'RESOLVE', 'SELECTION', 'SELECTION_AFTER', 'SOURCE_CHANGED', 'STAT', 'TYPE', 'WG_UNKNOWN_MEMBER'))
HERE=Path(__file__).resolve().parent
SSH=['ssh','-T','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','ConnectTimeout=8','-o','ServerAliveInterval=15','-o','ServerAliveCountMax=3']
VMS=(100,101,103,121,130)
IP={100:'10.71.100.1',101:'10.71.100.2'}
MAX_INVENTORY=16*1024*1024

def route(vm,action):
    require(vm in VMS and action in ('scan','tar','identity','scope'),'transport action')
    if vm in IP:
        inner=SSH+['-i','/root/.ssh/pve_to_openwrt_mgts_ed25519','root@'+IP[vm],f'sh -s {vm} {action} / tar']
        return SSH+['pve-mgts',shlex.join(inner)]
    python='if [ "$(id -u)" -eq 0 ]; then exec python3 -; else exec sudo -n python3 -; fi'
    if vm==121: return SSH+['vm121',python]
    if vm==103: return SSH+['-i','/home/ops/.ssh/router_ops_ed25519','ops@10.71.100.86','sudo -n python3 -']
    return ['sudo','-n','python3','-']

def linux_program(vm,action,root='/',fixture=False):
    # The source modules are loaded in-memory. No target-side staging or import from cwd.
    validation=(HERE/'tar_validation.py').read_text(); collector=(HERE/'linux_collector.py').read_text()
    prefix='import sys, types, os, json\nsys.dont_write_bytecode=True\n'
    prefix+='m=types.ModuleType("tar_validation");sys.modules[m.__name__]=m;exec(compile('+repr(validation)+',"dr2b-tar-validation","exec"),m.__dict__)\n'
    prefix+='c=types.ModuleType("linux_collector");sys.modules[c.__name__]=c;exec(compile('+repr(collector)+',"dr2b-linux-collector","exec"),c.__dict__)\n'
    prefix+='from dataclasses import asdict\n'
    prefix+='root='+repr(root)+'\nvm='+str(vm)+'\naction='+repr(action)+'\nfixture='+repr(fixture)+'\n'
    prefix+='''try:
    if not fixture and (os.geteuid()!=0 or sys.flags.optimize): raise RuntimeError('privilege')
    if action=='identity':
        import subprocess,re
        gd='/home/ops/.vm130-source.git' if vm==130 else '/root/.vm%d-source.git'%vm
        wt='/opt/router-ops' if vm==130 else '/'
        cmd=['git','-c','safe.directory='+wt,'--git-dir='+gd,'--work-tree='+wt]
        vals=[subprocess.check_output(cmd+['rev-parse',v],stderr=subprocess.DEVNULL,text=True).strip() for v in ('HEAD','HEAD^{tree}')]
        if not all(re.fullmatch('[a-f0-9]{40}',v) for v in vals): raise RuntimeError('identity')
        print(json.dumps(dict(commit=vals[0],tree=vals[1])))
    else:
        r=c.Root(root,fixture=fixture)
        try:
            if action=='scan':
                _,entries,stamps=c.stable_scan(r,vm)
                print(json.dumps({'entries':{k:asdict(v) for k,v in entries.items()},'stamps':stamps},sort_keys=True,separators=(',',':')))
            elif action=='tar': c.capture_to(r,vm,sys.stdout.buffer)
            elif action=='scope':
                # Metadata-only scope evidence. No arbitrary key bytes, file hashes or values.
                import stat,re
                def safe(n):
                    if not re.fullmatch(r'[A-Za-z0-9_.-]{1,80}',n): return '[name-withheld]'
                    if re.fullmatch(r'[A-Fa-f0-9]{24,}',n) or (len(n)>32 and not re.search(r'[_.-]',n)): return '[name-withheld]'
                    return n
                def describe(d,depth=1):
                    try: names=r.children(d)
                    except FileNotFoundError: return {'present':False,'count':0,'items':[]}
                    out=[]
                    for n in names[:64]:
                        # Unknown suspicious names are counted but not followed or printed.
                        label=safe(n)
                        if label=='[name-withheld]':
                            out.append({'name':label}); continue
                        s=r.stat(d+'/'+n)
                        item={'name':label,'kind':'dir' if stat.S_ISDIR(s.st_mode) else 'link' if stat.S_ISLNK(s.st_mode) else 'file' if stat.S_ISREG(s.st_mode) else 'other','mode':format(stat.S_IMODE(s.st_mode),'04o'),'uid':s.st_uid,'gid':s.st_gid}
                        if item['kind']=='dir' and depth>1: item['children']=describe(d+'/'+n,depth-1)
                        out.append(item)
                    return {'present':True,'count':len(names),'items':out}
                dirs=['root/.ssh']+(['home/ops/.ssh'] if vm in (103,130) else [])
                data={d:describe(d) for d in dirs}
                if vm==130:
                    for d in ('opt/router-ops/state/canonical','opt/router-ops/state/private-mirrors','opt/router-ops/state/source-remotes','opt/router-ops/etc/machine-models'):
                        data[d]=describe(d,2)
                if vm==121:
                    try:
                        users={'hmn-ingest','capacity-ingest'}
                        records=[x.split(':') for x in r.read_small('etc/passwd').decode('utf-8','strict').splitlines()]
                        homes={x[0]:x[5] for x in records if len(x)==7 and x[0] in users}
                        data['ingestion_homes']={u:('home' if h=='/home/'+u else 'var-lib' if h=='/var/lib/'+u else 'other') for u,h in homes.items()}
                        if set(homes)!=users: data['ingestion_homes']='UNRESOLVED'
                    except Exception: data['ingestion_homes']='UNRESOLVED'
                # No per-file hash is emitted in this mode.
                print(json.dumps(data,sort_keys=True))
            else: raise RuntimeError('action')
        finally: r.close()
except Exception:
    print('RESULT=STOP_DR2B_LINUX_COLLECTOR',file=sys.stderr)
    sys.exit(1)
'''
    return prefix.encode()

def openwrt_program(vm,action):
    if action in ('scan','tar'): return (HERE/'openwrt_collector.sh').read_bytes()
    if action=='identity':
        return f'''set -eu
[ "$(id -u)" = 0 ]
git --git-dir=/root/.vm{vm}-source.git --work-tree=/ rev-parse HEAD 'HEAD^{{tree}}'
'''.encode()
    # Metadata from known directories. Unrecognized or high-entropy filenames withheld.
    return b'''set -eu
[ "$(id -u)" = 0 ]
printf 'TAR_NO_RECURSION='; if tar --help 2>&1 | grep -q -- --no-recursion; then echo yes; else echo no; fi
printf 'XATTR_TOOL='; if command -v getfattr >/dev/null 2>&1; then echo yes; else echo no; fi
printf 'VAR_LINK='; [ -L /var ] && [ "$(readlink /var)" = tmp ] && echo tmp || echo other
for d in /root/.ssh /etc/dropbear /etc/wireguard; do
 [ -d "$d" ] && [ ! -L "$d" ] || continue
 echo "DIR=$d"
 for p in "$d"/* "$d"/.[!.]* "$d"/..?*; do
  [ -e "$p" ] || [ -L "$p" ] || continue
  n=${p##*/}
  case "$n" in *[!A-Za-z0-9_.-]*|'') echo ITEM_WITHHELD; continue;; esac
  [ "${#n}" -le 80 ] || { echo ITEM_WITHHELD; continue; }
  case "$n" in authorized_keys|authorized_keys2|config|known_hosts|known_hosts.*|id_*|router_*|github*|dropbear_*|*.key|*.pub|*.conf|*.priv) ;;
    *) echo ITEM_OTHER; continue;; esac
  printf 'ITEM=%s ' "$n"; stat -c 'MODE=%a UID=%u GID=%g' "$p"
 done
done
if [ -d /root/hmn/configs ]; then
 find /root/hmn/configs -print | awk '{n++;len+=length($0)+1; if(length($0)>max)max=length($0)}END{print "PROVIDER_MEMBERS="n;print "PROVIDER_PATH_BYTES="len;print "PROVIDER_MAX_PATH="max}'
fi
''' 

def payload(vm,action): return openwrt_program(vm,action) if vm in IP else linux_program(vm,action)

def read_private(vm,action,timeout=420):
    require(action in ('identity','scope','scan'),'private action')
    # Source scans are small and bounded by the collector; stdout remains in memory.
    scan = action=='scan'
    result=subprocess.run(route(vm,action),input=payload(vm,action),stdout=subprocess.PIPE,stderr=subprocess.PIPE if scan else subprocess.DEVNULL,timeout=timeout,check=False)
    if result.returncode:
        if scan:
            categories=set()
            if vm in IP:
                for line in result.stderr.splitlines():
                    m=re.fullmatch(rb'RESULT=STOP_DR2B_OPENWRT_([A-Z_]+)',line)
                    if m and m.group(1).decode('ascii') in OPENWRT_SCAN_STOPS:
                        categories.add(m.group(1).decode('ascii'))
            elif b'RESULT=STOP_DR2B_LINUX_COLLECTOR' in result.stderr.splitlines():
                categories.add('LINUX_COLLECTOR')
            for category in sorted(categories or {'UNCLASSIFIED'}):
                print(f'DR2B_VM{vm}_SCAN_STOP_CATEGORY={category}',file=sys.stderr,flush=True)
        # Do not attach raw input/output to an exception that could be logged.
        raise subprocess.CalledProcessError(result.returncode, ['private-source',action])
    require(len(result.stdout)<=MAX_INVENTORY,'private response limit')
    return result.stdout

def inventory(vm,raw):
    if vm in IP: return openwrt_inventory.parse(raw)
    value=json.loads(raw); require(set(value)=={'entries','stamps'},'private inventory schema')
    entries={k:Entry(**v) for k,v in value['entries'].items()}
    require(0<len(entries)<=100000,'private inventory entries')
    return entries,value['stamps']

def identity(vm,raw):
    if vm in IP:
        values=raw.decode('ascii').split(); require(len(values)==2,'identity response'); out=dict(commit=values[0],tree=values[1])
    else: out=json.loads(raw)
    require(set(out)=={'commit','tree'} and all(re.fullmatch('[a-f0-9]{40}',x) for x in out.values()),'identity invalid')
    return out

if __name__=='__main__':
    print('RESULT=STOP_DR2B_INTERNAL_MODULE_ONLY',file=sys.stderr)
    sys.exit(1)
