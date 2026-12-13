#!/usr/bin/env python3
"""Standalone live dry-run; apply helper is dormant until separately accepted activation."""
import os, shlex, subprocess, sys
from pathlib import Path
import dr2a_rotation_plan as r

SSH=['ssh','-T','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','ConnectTimeout=8','-o','ServerAliveInterval=15','-o','ServerAliveCountMax=3','pve-mgts']

def remote_program(expected_run=None):
    root=Path(__file__).parent
    planner=(root/'dr2a_rotation_plan.py').read_text()
    if expected_run is None:
        return planner
    r.need(r.RUN.fullmatch(expected_run) is not None, 'expected capture id')
    apply=(root/'rotation_apply_candidate.py').read_text()
    # Load exact local managed source in memory on PVE, without writing any code there.
    return 'import sys, types, os, datetime as dt\n' + \
        'r=types.ModuleType("dr2a_rotation_plan")\nsys.modules[r.__name__]=r\nexec(compile('+repr(planner)+',"dr2a_rotation_plan.py","exec"),r.__dict__)\n' + \
        'a=types.ModuleType("rotation_apply_candidate")\nexec(compile('+repr(apply)+',"rotation_apply_candidate.py","exec"),a.__dict__)\n' + \
        'r.need(os.geteuid()==0 and not sys.flags.optimize,"execution identity")\n' + \
        'fd=os.open(r.MOUNT,r.DIRFLAGS)\ntry:\n rows,removed=a.rotate(fd,r.mount_identity,dt.datetime.now(dt.timezone.utc),'+repr(expected_run)+',dry_run=False)\nfinally:\n os.close(fd)\n' + \
        'print("KEEP_COUNT="+str(sum(bool(x[2]) for x in rows)))\nprint("PRUNED_COUNT="+str(len(removed)))\nprint("RESULT=PASS_DR2A_ROTATION_APPLY")\n'

def dispatch(expected_run=None, *, lease_fd=None):
    program=remote_program(expected_run)
    cmd=SSH+['timeout --signal=TERM --kill-after=10s 600s python3 -E -B -c '+shlex.quote(program)]
    result=subprocess.run(cmd,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,check=True,timeout=630,
                          pass_fds=() if lease_fd is None else (lease_fd,))
    marker=b'RESULT=PASS_DR2A_ROTATION_DRY_RUN' if expected_run is None else b'RESULT=PASS_DR2A_ROTATION_APPLY'
    r.need(result.stdout.splitlines()[-1:]==[marker],'rotation result')
    sys.stdout.buffer.write(result.stdout);sys.stdout.flush()

if __name__=='__main__':
    # No CLI path to deletion; separate source activation must call dispatch(run).
    if sys.argv[1:]!=['--dry-run'] or os.geteuid()==0 or sys.flags.optimize:
        raise SystemExit(2)
    try: dispatch()
    except Exception:
        print('RESULT=STOP_DR2A_ROTATION_DRY_RUN',file=sys.stderr);raise SystemExit(1)
