"""Scheduled capture then bounded retention. Manual capture is unchanged."""
import os
import re
import subprocess
import sys
from pathlib import Path
import rotation_dispatch
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import backup_coordination as coord

CAPTURE = "/opt/router-ops/bin/router-dr2a-postgres-once"
ID = re.compile(rb"BACKUP_ID=(\d{8}T\d{6}Z-[a-f0-9]{16})")

def scheduled(capture, rotate, emit=print):
    try:
        result = capture()
    except Exception:
        emit("RESULT=STOP_DR2A_SCHEDULE_CAPTURE_EXECUTION")
        return 1
    lines = result.stdout.splitlines()
    match = ID.fullmatch(lines[0]) if len(lines) == 2 else None
    if result.returncode or match is None or lines[1] != b"RESULT=PASS_DR2A_CAPTURE":
        emit("RESULT=STOP_DR2A_SCHEDULE_CAPTURE")
        return 1
    run = match.group(1).decode("ascii")
    emit("BACKUP_ID=" + run)
    emit("RESULT=PASS_DR2A_CAPTURE")
    try:
        rotate(run)
    except Exception:
        # Preserve the committed capture. Nonzero service status surfaces the
        # rotation error; systemd timer remains scheduled for the next hour.
        emit("RESULT=STOP_DR2A_SCHEDULE_ROTATION_CAPTURE_PRESERVED")
        return 1
    emit("RESULT=PASS_DR2A_SCHEDULE_CAPTURE_AND_ROTATION")
    return 0

def main():
    if (sys.argv[1:] or sys.flags.optimize or os.geteuid() == 0
        or subprocess.check_output(["id", "-un"], text=True).strip() != "ops"
        or Path(__file__).resolve() != Path("/opt/router-ops/libexec/dr2a/scheduled.py")):
        return 2
    return coord.schedule("a", lambda fd: scheduled(lambda: coord.capture_child(fd, [CAPTURE, "--once"], stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=False),
                    lambda run: rotation_dispatch.dispatch(run, lease_fd=fd), lambda x: print(x, flush=True)), emit=lambda x: print(x, flush=True))

if __name__ == "__main__":
    raise SystemExit(main())
