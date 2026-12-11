#!/usr/bin/env python3
"""Standalone live dry-run; apply helper is dormant until separately accepted activation."""
import os, shlex, subprocess, sys
from pathlib import Path
import dr2b_rotation_plan as r

SSH=['ssh','-T','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','ConnectTimeout=8','-o','ServerAliveInterval=15','-o','ServerAliveCountMax=3','pve-mgts']

def remote_program():
    return (Path(__file__).parent/'dr2b_rotation_plan.py').read_text()

def dispatch():
    program=remote_program()
    cmd=SSH+['timeout --signal=TERM --kill-after=10s 600s python3 -E -B -c '+shlex.quote(program)]
    result=subprocess.run(cmd,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,check=True,timeout=630)
    r.need(result.stdout.splitlines()[-1:]==[b'RESULT=PASS_DR2B_ROTATION_DRY_RUN'],'rotation result')
    sys.stdout.buffer.write(result.stdout);sys.stdout.flush()

if __name__=='__main__':
    # No live deletion path; separate activation requires a new release.
    if sys.argv[1:]!=['--dry-run'] or os.geteuid()==0 or sys.flags.optimize:
        raise SystemExit(2)
    try: dispatch()
    except Exception:
        print('RESULT=STOP_DR2B_ROTATION_DRY_RUN',file=sys.stderr);raise SystemExit(1)
