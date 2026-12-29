"""Offline capture orchestration: producers and transport are injected, never production SSH."""
import datetime
import hashlib
import json
import secrets
import re
import subprocess
import sys
from pathlib import Path
import crypto
from tar_validation import InvalidArchive, validate, require

VMS = (100, 101, 103, 121, 130)

# Finite categories only. Protected archive names, paths, values and raw errors
# never leave this module through the journal.
VALIDATION_CATEGORY = {
    'inventory mismatch':'INVENTORY_MISMATCH',
    'missing member':'MEMBERS_MISSING',
    'unexpected or duplicate member':'MEMBERS_UNEXPECTED',
    'unresolved target':'LINK_UNRESOLVED',
    'symlink cycle':'LINK_CYCLE',
    'symlink escape':'LINK_ESCAPE',
    'truncated archive':'TAR_TRUNCATED',
    'invalid tar header':'TAR_INVALID_HEADER',
    'decrypt/digest mismatch':'DECRYPT_OR_DIGEST_MISMATCH',
}
SAFE_DIAGNOSTIC = re.compile(
    rb'DR2B_VM(?:100|101|103|121|130)_CAPTURE_STOP=(?:ENCRYPT:SOURCE_OR_ENCRYPT_FAILED'
    rb'|ROUNDTRIP:(?:INVENTORY_MISMATCH|MEMBERS_MISSING|MEMBERS_UNEXPECTED|LINK_UNRESOLVED'
    rb'|LINK_CYCLE|LINK_ESCAPE|TAR_TRUNCATED|TAR_INVALID_HEADER|DECRYPT_OR_DIGEST_MISMATCH|VALIDATION_OR_IO)'
    rb'|FINALIZE:CIPHERTEXT_READBACK_FAILED)'
)

def report(vm, phase, category):
    print(f'DR2B_VM{vm}_CAPTURE_STOP={phase}:{category}',file=sys.stderr,flush=True)

def roundtrip(home, dest, inventory, allowed_links, digest):
    with subprocess.Popen(crypto.g(home,'--decrypt',str(dest)), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as proc:
        class HashStream:
            def __init__(self, source): self.source=source; self.h=hashlib.sha256()
            def read(self,n):
                data=self.source.read(n); self.h.update(data); return data
        try:
            reader=HashStream(proc.stdout)
            validate(reader, inventory, allowed_links)
            require(proc.wait()==0 and reader.h.hexdigest()==digest,'decrypt/digest mismatch')
        except BaseException:
            if proc.poll() is None: proc.kill()
            proc.wait()
            raise


def capture(home, stage, pub, recovery, sub, plans, source_ids):
    require(not sys.flags.optimize, 'assertions required by reference crypto')
    require(set(plans) == set(VMS) == set(source_ids), 'five components required')
    for value in source_ids.values():
        require(set(value) == {'commit','tree'} and all(re.fullmatch(r'[0-9a-f]{40}', x) for x in value.values()), 'source identity')
    started = datetime.datetime.now(datetime.timezone.utc)
    verify_sub = crypto.prepare(home, pub, recovery, sub)
    meta = dict(run=started.strftime('%Y%m%dT%H%M%SZ')+'-'+secrets.token_hex(8),
        started_utc=started.strftime('%Y-%m-%dT%H:%M:%SZ'),schema='dr2b-secret-state-v1',
        recovery_fpr=recovery,verification='full-tar-inventory-and-roundtrip',files={},machines={})
    for vm in VMS:
        plan = plans[vm]() if callable(plans[vm]) else plans[vm]
        require(len(plan) in (3,4), "collector plan shape")
        producer, inventory, allowed_links = plan[:3]
        if len(plan)==4: plan[3]("before")
        before=datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
        dest = stage / f'vm{vm}.tar.gpg'
        try:
            digest = crypto.encrypt(home, producer, dest, verify_sub, sub)
        except Exception:
            report(vm, 'ENCRYPT', 'SOURCE_OR_ENCRYPT_FAILED')
            raise
        if len(plan)==4: plan[3]("after")
        try:
            roundtrip(home, dest, inventory, allowed_links, digest)
        except Exception as exc:
            category = VALIDATION_CATEGORY.get(str(exc), 'VALIDATION_OR_IO') if isinstance(exc,InvalidArchive) else 'VALIDATION_OR_IO'
            report(vm, 'ROUNDTRIP', category)
            raise
        try:
            with dest.open('rb') as f: checksum=hashlib.file_digest(f,'sha256').hexdigest()
            size = dest.stat().st_size
        except OSError:
            report(vm, 'FINALIZE', 'CIPHERTEXT_READBACK_FAILED')
            raise
        meta['files'][dest.name]={'size':size,'sha256':checksum}
        meta['machines'][f'vm{vm}']={**source_ids[vm], 'started_utc':before, 'completed_utc':datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}
    return meta

def publish(meta, stage, command):
    require(not sys.flags.optimize,'assertions required')
    with subprocess.Popen(command,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL) as p:
        try:
            p.stdin.write(json.dumps(meta,sort_keys=True).encode()+b'\n')
            for name in sorted(meta['files']):
                # VM numbers are all three digits; sort order is receiver NAMES order.
                with (stage/name).open('rb') as f: crypto.pump(f,p.stdin)
            p.stdin.close()
            answer=p.stdout.read(4096)
            require(p.wait()==0 and answer==b'RESULT=PASS_DR2B_USB_PUBLISHED\n','publication failure')
        except BaseException:
            if p.poll() is None: p.kill()
            p.wait()
            raise
