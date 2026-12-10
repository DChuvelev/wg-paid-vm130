#!/usr/bin/env python3
"""Bounded collector for Debian targets; no live entrypoint or restore command.
All payloads and inventories are private streams. Test roots are supplied by fixtures.
"""
import contextlib
import hashlib
import io
import json
import os
import re
import stat
import posixpath
import tarfile
from pathlib import PurePosixPath
from dataclasses import asdict
from tar_validation import Entry, require, canonical, LIMIT, MAX_MEMBERS

SAFE = re.compile(r'[A-Za-z0-9_.:@+=-]+\Z')
PRIVATE = 0o077


def clean(name):
    require(canonical(name) == name and all(SAFE.fullmatch(p) for p in name.split('/')), 'unsupported source path')
    return name


def fingerprint(s):
    return (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid, s.st_size, s.st_mtime_ns, s.st_ctime_ns, s.st_nlink)


class Root:
    def __init__(self, path,fixture=False):
        require(not fixture or os.path.abspath(path)!='/','fixture root')
        self.fixture=fixture
        self.fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    def close(self): os.close(self.fd)
    @contextlib.contextmanager
    def parent(self, name):
        parts = clean(name).split('/')
        fd = os.dup(self.fd)
        try:
            for p in parts[:-1]:
                nxt = os.open(p, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                os.close(fd); fd = nxt
            yield fd, parts[-1]
        finally: os.close(fd)
    def stat(self, name):
        with self.parent(name) as (fd,p): return os.stat(p, dir_fd=fd, follow_symlinks=False)
    def children(self, name):
        with self.parent(name) as (fd,p):
            child = os.open(p, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            try:
                out = sorted(os.listdir(child))
                require(len(out) <= MAX_MEMBERS, 'directory limit')
                return out
            finally: os.close(child)
    def link(self,name):
        with self.parent(name) as (fd,p): return os.readlink(p,dir_fd=fd)
    @contextlib.contextmanager
    def file(self,name,expected=None):
        with self.parent(name) as (fd,p):
            # O_NONBLOCK prevents hanging on a raced FIFO before fstat.
            f = os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd)
            with os.fdopen(f,'rb') as stream:
                s=os.fstat(f)
                require(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_size<=LIMIT,'unsupported source file')
                require(not os.listxattr(f),'source xattrs need explicit restore policy')
                before=fingerprint(s)
                require(expected is None or before==expected,'source changed before read')
                yield s,stream
                require(fingerprint(os.fstat(f))==before,'source changed during read')
                require(fingerprint(os.stat(p,dir_fd=fd,follow_symlinks=False))==before,'source replaced during read')
    def read_small(self,name,maxsize=1024*1024):
        with self.file(name) as (s,f):
            require(s.st_size<=maxsize,'small-file bound')
            data=f.read(maxsize+1); require(len(data)==s.st_size,'source length changed')
            return data


class Plan:
    def __init__(self,root):
        self.root=root; self.paths={}; self.virtual={}
    def add(self,name,kind='file',optional=False,private=False):
        clean(name)
        try: s=self.root.stat(name)
        except FileNotFoundError:
            require(optional,'required path absent'); return False
        checks={'file':stat.S_ISREG,'dir':stat.S_ISDIR,'link':stat.S_ISLNK}
        require(checks[kind](s.st_mode),'unexpected source type')
        require(not private or stat.S_IMODE(s.st_mode)&PRIVATE==0,'secret mode too permissive')
        if private and (name.startswith(('root/','opt/wg-access/','etc/wg-paid/')) or name.startswith('etc/ssh/')):
            require(s.st_uid==(os.geteuid() if self.root.fixture else 0),'unexpected secret owner')
        if kind=='file': require(s.st_nlink==1,'hard-linked source file')
        previous=self.paths.get(name)
        require(previous is None or previous==kind,'conflicting selection')
        self.paths[name]=kind
        require(len(self.paths)<=MAX_MEMBERS,'member limit')
        return True
    def selected_children(self,directory,regex,required=False,private=False):
        if not self.add(directory,'dir',optional=not required): return
        for name in self.root.children(directory):
            if regex.fullmatch(name): self.add(directory+'/'+name,private=private)
    def tree(self,directory,optional=False):
        # Only for explicitly scoped dedicated roots. No symlink inside these roots.
        if not self.add(directory,'dir',optional=optional): return
        stack=[directory]
        while stack:
            p=stack.pop()
            for child in self.root.children(p):
                name=clean(p+'/'+child); s=self.root.stat(name)
                if stat.S_ISDIR(s.st_mode): self.add(name,'dir'); stack.append(name)
                elif stat.S_ISREG(s.st_mode): self.add(name)
                else: require(False,'unapproved object in dedicated root')
    def current_snapshot(self,directory):
        self.add(directory,'dir'); self.add(directory+'/snapshots','dir')
        link=directory+'/current'; self.add(link,'link'); target=self.root.link(link)
        resolved=posixpath.normpath(target.lstrip('/') if target.startswith('/') else posixpath.join(directory,target))
        require(resolved.startswith(directory+'/snapshots/') and len(resolved.split('/'))==len(directory.split('/'))+2,'snapshot target outside scope')
        self.tree(resolved)
    def ssh_identity(self,directory,name):
        self.add(directory+'/'+name,private=True)
        self.add(directory+'/'+name+'.pub')
    def ssh(self,directory,required=True):
        if not self.add(directory,'dir',optional=not required,private=True): return
        # No wildcard collection of arbitrary private identities. Accepted exact names
        # plus standard trust files; any additional identity needs explicit scope review.
        standard=('authorized_keys','authorized_keys2','known_hosts','config')
        for item in standard: self.add(directory+'/'+item,optional=True)
    def host_keys(self):
        count=0
        for alg in ('rsa','ecdsa','ed25519'):
            key='etc/ssh/ssh_host_'+alg+'_key'
            if self.add(key,optional=True,private=True):
                self.add(key+'.pub'); count+=1
        require(count>0,'host identity missing')
    def accounts(self, users):
        # Snapshot only required account records, primary and supplementary groups.
        # Never copy full account databases; virtual names are restore evidence only.
        tables={name:self.root.read_small('etc/'+name).decode('utf-8','strict').splitlines() for name in ('passwd','shadow','group','gshadow')}
        def choose(lines,names):
            out=[x for x in lines if x.split(':',1)[0] in names]
            require({x.split(':',1)[0] for x in out}==set(names) and len(out)==len(names),'account record mismatch')
            return out
        passwd=choose(tables['passwd'],users); shadow=choose(tables['shadow'],users)
        gids={x.split(':')[3] for x in passwd}
        groups=[]
        for line in tables['group']:
            row=line.split(':'); require(len(row)==4,'group row invalid')
            if row[2] in gids or set(row[3].split(','))&set(users): groups.append(line)
        require(gids<={x.split(':')[2] for x in groups},'missing primary group')
        groupnames={x.split(':')[0] for x in groups}
        gshadow=choose(tables['gshadow'],groupnames)
        for name,rows in [('passwd',passwd),('shadow',shadow),('group',groups),('gshadow',gshadow)]:
            self.virtual['dr2b-evidence/accounts/'+name]=('\n'.join(sorted(rows))+'\n').encode()
        return {x.split(':')[0]:x.split(':')[5] for x in passwd}
    def scan(self):
        entries={}; stamps={}; total=0
        for p,kind in sorted(self.paths.items()):
            s=self.root.stat(p); mode=stat.S_IMODE(s.st_mode); stamp=fingerprint(s)
            if kind=='file':
                with self.root.file(p,stamp) as (_,f):
                    digest=hashlib.file_digest(f,'sha256').hexdigest()
                entry=Entry(kind,mode,s.st_uid,s.st_gid,s.st_size,int(s.st_mtime),digest)
            elif kind=='dir':
                require(stat.S_ISDIR(s.st_mode),'directory changed')
                entry=Entry(kind,mode,s.st_uid,s.st_gid,mtime=int(s.st_mtime))
            else:
                require(stat.S_ISLNK(s.st_mode),'link changed')
                entry=Entry(kind,mode,s.st_uid,s.st_gid,mtime=int(s.st_mtime),link=self.root.link(p))
                require(fingerprint(self.root.stat(p))==stamp,'link changed')
            entries[p]=entry; stamps[p]=stamp; total+=entry.size
            require(total+1024*len(entries)<=LIMIT,'source size limit')
        for p,data in self.virtual.items():
            require(p not in entries,'virtual path collision')
            entries[p]=Entry('file',0o600,0,0,len(data),0,hashlib.sha256(data).hexdigest())
        return entries,stamps
    def tar(self,output,expected,stamps):
        with tarfile.open(fileobj=output,mode='w|',format=tarfile.GNU_FORMAT) as tar:
            for name,e in sorted(expected.items()):
                item=tarfile.TarInfo(name); item.uid=e.uid; item.gid=e.gid; item.mode=e.mode; item.mtime=e.mtime; item.size=e.size
                if name in self.virtual: tar.addfile(item,io.BytesIO(self.virtual[name])); continue
                if e.kind=='file':
                    with self.root.file(name,stamps[name]) as (_,f): tar.addfile(item,f)
                else:
                    require(fingerprint(self.root.stat(name))==stamps[name],'metadata changed before tar')
                    if e.kind=='dir': item.type=tarfile.DIRTYPE
                    else: item.type=tarfile.SYMTYPE; item.linkname=e.link
                    tar.addfile(item)


def agent_paths(plan):
    raw=plan.root.read_small('opt/wg-access/agent/agent.env').decode('utf-8','strict')
    wanted={'STATE_FILE','REMOTE_SSH_KEY'}; found={}
    for line in raw.splitlines():
        k,sep,v=line.partition('=')
        if sep and k.strip() in wanted:
            k=k.strip(); require(k not in found,'duplicate agent setting'); v=v.strip()
            require(v.startswith('/') and not v.startswith('//'),'agent path must be absolute')
            name=clean(v[1:]); roots=('opt/wg-access/agent/','opt/wg-access/runtime/','root/.ssh/')
            require(any(name.startswith(r) for r in roots),'agent path outside approved roots')
            require(not any(x in name.lower() for x in ('.bak','.old','.log','/logs/','/tmp/')),'unexpected agent path')
            found[k]=name
    require(set(found)==wanted and len(set(found.values()))==2,'agent settings incomplete')
    for path in found.values(): plan.add(path,private=True)


def plan_for(root,vm):
    p=Plan(root); p.host_keys()
    # root SSH trust/authorization, not arbitrary root identity keys
    p.ssh('root/.ssh')
    if vm==121:
        p.ssh_identity('root/.ssh','github_wg_paid_vm121_ed25519')
        for d in ('opt/wg-access/runtime/secrets','opt/wg-access/agent'):
            p.add(d,'dir')
        for path in ('opt/wg-access/.env','opt/wg-access/runtime/credential-keyring.json','opt/wg-access/runtime/secrets/smtp-vpn.password','opt/wg-access/runtime/secrets/admin-auth.token','root/.config/secret-studio/yookassa-live.env','opt/wg-access/agent/agent.env'):
            p.add(path,private=True)
        agent_paths(p)
        homes=p.accounts({'hmn-ingest','capacity-ingest'})
        for user,home in homes.items():
            require(home in ('/home/'+user,'/var/lib/'+user),'unapproved ingestion home')
            p.add(home[1:]+'/.ssh','dir'); p.add(home[1:]+'/.ssh/authorized_keys')
    elif vm==103:
        p.ssh_identity('root/.ssh','wg-paid-vm103-deploy')
        p.add('etc/caddy/admin-tls','dir'); p.add('etc/wg-paid/secrets/nicru-acme','dir')
        for name in ('crt','key'): p.add('etc/caddy/admin-tls/admin.secret-studio.ru.'+name)
        for name in ('user','password','service_id','secret'): p.add('etc/wg-paid/secrets/nicru-acme/'+name,private=True)
        p.tree('var/lib/wg-paid/admin-acme')
        # Shared ACME account state is common infrastructure; include only WG Paid
        # certificate domains, not the Burime certificate/private application key.
        base='var/lib/caddy/.local/share/caddy'
        p.add(base,'dir'); p.tree(base+'/acme',optional=True)
        certs=base+'/certificates'; p.add(certs,'dir')
        allowed={'reports.secret-studio.ru','reports001.secret-studio.ru','access.secret-studio.ru'}
        found=set()
        for issuer in root.children(certs):
            issuer_path=certs+'/'+issuer
            if not stat.S_ISDIR(root.stat(issuer_path).st_mode): continue
            for host in sorted(allowed & set(root.children(issuer_path))):
                p.add(issuer_path,'dir'); p.tree(issuer_path+'/'+host); found.add(host)
        require(found==allowed,'required WG Paid certificate store missing')
        p.ssh('home/ops/.ssh'); p.accounts({'library','caddy'})
        # Preserve chroot metadata as evidence; do not traverse bind-mounted content.
        p.add('srv/sftp','dir'); p.add('srv/sftp/library','dir')
    elif vm==130:
        p.ssh('home/ops/.ssh')
        for key in ('router_ops_ed25519','router_ops_pve_mgts_ed25519','github_wg_paid_vm130_ed25519','vm130_github_ed25519'):
            p.ssh_identity('home/ops/.ssh',key)
        # Shared SSH config snippets, no key files or historical backups.
        if p.add('home/ops/.ssh/config.d','dir',optional=True):
            for name in root.children('home/ops/.ssh/config.d'):
                if re.fullmatch(r'[A-Za-z0-9_.-]+\.conf',name) and 'burime' not in name.lower():
                    p.add('home/ops/.ssh/config.d/'+name,private=True)
        for name in ('inventory/ACCESS_MAP_CURRENT.md','inventory/access-map.md','inventory/access-map.yml','inventory.tsv','public/.router-public-token'):
            p.add('opt/router-ops/'+name,private=name.endswith(('.yml','.md','token')))
        for dirn in ('hmn-ingest-ssh','capacity-ingest-ssh'):
            base='opt/router-ops/state/'+dirn
            p.ssh(base); p.add(base+'/id_ed25519',private=True); p.add(base+'/id_ed25519.pub',optional=True)
        for name in ('current-vm101-canonical.env','current-vm101-reference.env','current-vm101-git-source.env'):
            p.add('opt/router-ops/state/'+name,optional=True)
        p.add('opt/router-ops/etc/machine-models','dir')
        p.add('opt/router-ops/etc/machine-models/vm101.json')
        for sub in ('canonical','private-mirrors'):
            p.current_snapshot('opt/router-ops/state/'+sub+'/vm101')
        # Bare Git repo, historical snapshots and staging are DR2C, not hot secrets.

    else: raise ValueError('unsupported linux vm')
    return p


def stable_scan(root,vm):
    plan=plan_for(root,vm); entries,stamps=plan.scan(); return plan,entries,stamps


def capture_to(root,vm,output):
    first,entries,stamps=stable_scan(root,vm)
    first.tar(output,entries,stamps)
    second,entries2,stamps2=stable_scan(root,vm)
    require(entries==entries2 and stamps==stamps2,'source changed across capture')
    return entries
