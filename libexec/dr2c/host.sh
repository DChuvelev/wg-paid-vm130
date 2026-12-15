#!/usr/bin/env bash
# Executed on PVE via the existing ops SSH transport; no persistent host installation.
set -Eeuo pipefail
umask 077
export LC_ALL=C
MODE="${1:-}"
case "$MODE" in
 initial) VMS=(100 101 102 103 105 121 130 140); KEEP=keep-all=1; SUB=baseline;;
 daily) VMS=(100 101); KEEP=keep-last=14; SUB=dump;;
 weekly) VMS=(102 103 105 121 130 140); KEEP=keep-last=4; SUB=dump;;
 *) echo RESULT=STOP_DR2C_INVALID_MODE; exit 64;;
esac
if [[ "${2:-}" != RECOVERY_EXTERNALLY_VERIFIED ]]; then
 echo RESULT=STOP_DR2C_RECOVERY_NOT_CONFIRMED; exit 64
fi
BASE=/mnt/mgts-rescue
IMG="$BASE/dr2c/full-vm.luks"
KEY=/root/dr2c/auto.key
MAP=mgts-dr2c
DEV="/dev/mapper/$MAP"
MP=/mnt/mgts-dr2c
USB_UUID=47e19842-39b8-4086-89f2-9f9b06b808b3
LUKS_UUID=ea7027d6-80dd-4827-8676-95a8bda6cd1d
FS_UUID=6a630770-5c46-4c22-a1ed-2ec6f0d3146d
LOOP=''
OPENED=0
MOUNTED=0
usb_ok(){ [[ "$(findmnt -rn -o UUID --mountpoint "$BASE")" == "$USB_UUID" && "$(findmnt -rn -o FSTYPE --mountpoint "$BASE")" == ext4 ]]; }
guard(){
 usb_ok || return 1
 [[ -n "$LOOP" && -b "$LOOP" && -b "$DEV" ]] || return 1
 [[ "$(cryptsetup luksUUID "$LOOP")" == "$LUKS_UUID" ]] || return 1
 [[ "$(blkid -p -s UUID -o value "$DEV")" == "$FS_UUID" ]] || return 1
 local actual expected opts
 actual="$(findmnt -rn -o MAJ:MIN --mountpoint "$MP")" || return 1
 expected="$(lsblk -dnro MAJ:MIN "$DEV")" || return 1
 [[ -n "$expected" && "$actual" == "$expected" ]] || return 1
 [[ "$(findmnt -rn -o FSTYPE --mountpoint "$MP")" == ext4 ]] || return 1
 opts="$(findmnt -rn -o OPTIONS --mountpoint "$MP")" || return 1
 [[ ",$opts," == *,rw,* ]] || return 1
 [[ "$(cat "$MP/.dr2c-identity")" == MGTS-DR2C-FULL-VM-BACKUP-V1 ]] || return 1
}
cleanup(){
 local rc=$? actual expected
 trap - EXIT
 set +e
 cd "$BASE" || rc=1
 if (( MOUNTED )); then
  actual="$(findmnt -rn -o MAJ:MIN --mountpoint "$MP")"
  expected="$(lsblk -dnro MAJ:MIN "$DEV")"
  if [[ -z "$expected" || "$actual" != "$expected" ]]; then echo RESULT=STOP_DR2C_CLEANUP_MOUNT_IDENTITY; exit 1; fi
  umount "$MP" || { echo RESULT=STOP_DR2C_UNMOUNT; exit 1; }
 fi
 if (( OPENED )); then cryptsetup close "$MAP" || { echo RESULT=STOP_DR2C_CLOSE; exit 1; }; fi
 if [[ -n "$LOOP" ]]; then losetup -d "$LOOP" || { echo RESULT=STOP_DR2C_LOOP; exit 1; }; fi
 rmdir "$MP" || rc=1
 if (( rc == 0 )); then echo "RESULT=PASS_DR2C_${MODE^^}"; else echo "RESULT=STOP_DR2C_${MODE^^} RC=$rc"; fi
 exit "$rc"
}
[[ $(id -u) == 0 ]]
exec 8>/run/lock/mgts-dr2c.lock
flock -n 8 || { echo RESULT=STOP_DR2C_HOST_BUSY; exit 75; }
echo 'DR2C_PREFLIGHT=BEGIN'
usb_ok
cd "$BASE"
[[ -f "$IMG" && ! -L "$IMG" && $(stat -c '%u:%g:%a:%s' "$IMG") == 0:0:600:274877906944 ]]
[[ -f "$KEY" && ! -L "$KEY" && $(stat -c '%u:%g:%a:%s' "$KEY") == 0:0:600:64 ]]
[[ ! -e "$DEV" && ! -L "$DEV" && -z "$(losetup -j "$IMG")" ]]
[[ ! -e "$MP" && ! -L "$MP" ]]
mkdir -m 700 "$MP"
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP
LOOP="$(losetup --find --show "$IMG")"
[[ "$(cryptsetup luksUUID "$LOOP")" == "$LUKS_UUID" ]]
cryptsetup open --key-file "$KEY" "$LOOP" "$MAP"
OPENED=1
mount -t ext4 -o rw,nosuid,nodev,noexec,noatime "$DEV" "$MP"
MOUNTED=1
guard
cd "$MP"
[[ ! -L "$SUB" ]]
mkdir -p -m 700 "$SUB"
[[ -d "$SUB" && $(stat -c '%u:%g:%a' "$SUB") == 0:0:700 ]]
DIR="$MP/$SUB"
shopt -s nullglob
for vm in "${VMS[@]}"; do
 guard
 free="$(df -B1 --output=avail "$MP" | tail -1)"
 (( free >= 21474836480 )) || { echo RESULT=STOP_DR2C_FREE_SPACE; exit 1; }
 before=("$DIR"/vzdump-qemu-"$vm"-*.vma.zst)
 echo "DR2C_BACKUP_VM=$vm"
 vzdump "$vm" --dumpdir "$DIR" --mode snapshot --compress zstd --prune-backups "$KEEP" </dev/null
 guard
 after=("$DIR"/vzdump-qemu-"$vm"-*.vma.zst)
 fresh=()
 for a in "${after[@]}"; do
  exists=0
  for b in "${before[@]}"; do if [[ "$a" == "$b" ]]; then exists=1; break; fi; done
  if (( ! exists )); then fresh+=("$a"); fi
 done
 [[ ${#fresh[@]} == 1 && -f "${fresh[0]}" && ! -L "${fresh[0]}" && -s "${fresh[0]}" ]]
 echo "DR2C_VERIFY_VM=$vm"
 zstd -q -d -c -- "${fresh[0]}" | vma verify /dev/stdin
 printf 'DR2C_VM_VERIFIED=%s BYTES=%s\n' "$vm" "$(stat -c %s "${fresh[0]}")"
done
sync -f "$MP"
df -h "$MP"
