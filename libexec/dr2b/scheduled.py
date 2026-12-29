"""Scheduled DR2B capture then bounded retention. Manual CLI stays unchanged."""
import os
import re
import resource
import subprocess
import sys
from pathlib import Path
import rotation_dispatch
from capture import SAFE_DIAGNOSTIC
from identity_diagnostics import SAFE_IDENTITY
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import backup_coordination as coord

CAPTURE = "/opt/router-ops/bin/router-dr2b-secret-state-once"
ID = re.compile(rb"BACKUP_ID=(\d{8}T\d{6}Z-[a-f0-9]{16})")
EXPECTED = [f"VM{vm}_{stage}".encode() for vm in (100,101,103,121,130) for stage in ("CAPTURE_BEGIN","SOURCE_STREAM_COMPLETE")]
ROUNDTRIP = b"RESULT=PASS_DR2B_ALL_FIVE_ROUNDTRIP"
PASS = b"RESULT=PASS_DR2B_CAPTURE"
SAFE = re.compile(rb"(?:DR2B_VM(?:100|101|103|121|130)_SCAN_STOP_CATEGORY=[A-Z_]+|RESULT=STOP_DR2B_CAPTURE)")

def scheduled(capture, rotate, emit=print):
    try:
        result = capture()
    except Exception:
        emit("RESULT=STOP_DR2B_SCHEDULE_CAPTURE_EXECUTION")
        return 1
    lines = result.stdout.splitlines()
    for line in lines:
        if line in EXPECTED or line == ROUNDTRIP or ID.fullmatch(line) or line == PASS:
            emit(line.decode("ascii"))
    stop_seen = False
    for line in (result.stderr or b"").splitlines():
        if SAFE.fullmatch(line) or SAFE_IDENTITY.fullmatch(line) or SAFE_DIAGNOSTIC.fullmatch(line):
            stop_seen = True
            emit(line.decode("ascii"))
    match = ID.fullmatch(lines[-2]) if len(lines) == len(EXPECTED)+3 else None
    if result.returncode or stop_seen or match is None or lines[:-2] != EXPECTED+[ROUNDTRIP] or lines[-1] != PASS:
        emit("RESULT=STOP_DR2B_SCHEDULE_CAPTURE")
        return 1
    if rotate is None:
        emit("RESULT=PASS_DR2B_RECOVERY_CAPTURE")
        return 0
    try:
        rotate(match.group(1).decode("ascii"))
    except Exception:
        emit("RESULT=STOP_DR2B_SCHEDULE_ROTATION_CAPTURE_PRESERVED")
        return 1
    emit("RESULT=PASS_DR2B_SCHEDULE_CAPTURE_AND_ROTATION")
    return 0

def main():
    if (sys.argv[1:] not in ([],["--recovery"]) or sys.flags.optimize or os.geteuid() == 0
        or subprocess.check_output(["id", "-un"], text=True).strip() != "ops"
        or Path(__file__).resolve() != Path("/opt/router-ops/libexec/dr2b/scheduled.py")):
        return 2
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    if sys.argv[1:]:
        # The installed --once launcher takes the same lock as scheduled backup.
        # This explicit capture does not advance the timetable or invoke rotation.
        return scheduled(lambda: subprocess.run([CAPTURE,"--once"],stdin=subprocess.DEVNULL,
                         stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=False),None,
                         lambda x: print(x,flush=True))
    return coord.schedule("b", lambda fd: scheduled(lambda: coord.capture_child(fd, [CAPTURE,"--once"],stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=False),
                    lambda run: rotation_dispatch.dispatch(run, lease_fd=fd),lambda x: print(x,flush=True)), emit=lambda x: print(x,flush=True))

if __name__ == "__main__":
    raise SystemExit(main())
