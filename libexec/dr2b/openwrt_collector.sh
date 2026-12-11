#!/bin/sh
# Private source streams; offline fixtures only. No installation, no writes.
set -eu
umask 077
export LC_ALL=C
VM=${1:?vm}; ACTION=${2:?action}; ROOT=${3:-/}; TAR=${4:-tar}
case "$VM:$ACTION" in 100:scan|100:tar|101:scan|101:tar) ;; *) exit 64;; esac
[ "$ROOT" != / ] || [ "$(id -u)" = 0 ] || exit 77
cd "$ROOT"
stop(){ echo "RESULT=STOP_DR2B_OPENWRT_${1}" >&2; exit 1; }
valid(){ case "$1" in ''|/*|*//*|*'/../'*|../*|*/..|..|*'/./'*|./*|*/.|.|*[!A-Za-z0-9_./:@+=-]*) stop PATH;; esac; }
parents(){ local p; p=$1; while [ "${p%/*}" != "$p" ]; do p=${p%/*}; [ -d "$p" ] && [ ! -L "$p" ] || stop ANCESTOR; done; }
add(){ local p k; p=$1; k=$2; valid "$p"; parents "$p"; case "$k" in f) [ -f "$p" ] && [ ! -L "$p" ] || stop REQUIRED_FILE;; d) [ -d "$p" ] && [ ! -L "$p" ] || stop REQUIRED_DIR;; l) [ -L "$p" ] || stop REQUIRED_LINK;; *) stop KIND;; esac; printf '%s\n' "$p"; }
opt(){ if [ -e "$1" ] || [ -L "$1" ]; then add "$1" "$2"; fi; }
ssh_trust(){ local d p; d=$1; add "$d" d; for p in authorized_keys authorized_keys2 config known_hosts; do opt "$d/$p" f; done; }
provider(){ local d p n; d=$1; add "$d" d; for p in "$d"/* "$d"/.[!.]* "$d"/..?*; do
 [ -e "$p" ] || [ -L "$p" ] || continue; valid "$p"; n=${p##*/}
 if [ -L "$p" ]; then case "$p" in root/hmn/configs/awg*/latest) add "$p" l;; *) stop PROVIDER_LINK;; esac
 elif [ -d "$p" ]; then provider "$p"
 elif [ -f "$p" ]; then case "$n" in *.conf|provider-catalog.tsv) add "$p" f;; *) stop PROVIDER_MEMBER;; esac
 else stop PROVIDER_TYPE; fi
 done; }
resolve(){ local x r; x=$1; r=$(readlink -f "$x") || stop RESOLVE; case "$ROOT" in /) printf '%s\n' "${r#/}";; *) case "$r" in "$ROOT"/*) printf '%s\n' "${r#"$ROOT"/}";; *) stop FIXTURE_ESCAPE;; esac;; esac; }
# Absolute references in actual tables are interpreted inside the explicit source root.
# For fixtures this is a mirror of that namespace. No path outside the provider or active generation is accepted.
aux(){ local c a g p name age now refs ref r oldifs
 c=root/hmn/cache; a=tmp/lib/router-egress-recovery/generations/active
 [ -L "$a" ] || stop ACTIVE_LINK; g=$(resolve "$a"); case "$g" in tmp/lib/router-egress-recovery/generations/staging/*) ;; *) stop ACTIVE_ROOT;; esac
 valid "$g"; [ -d "$g" ] && [ ! -L "$g" ] || stop ACTIVE_DIR
 [ -L "$c/ranked-awg1-current" ] || stop RANKED_LINK
 r=$(resolve "$c/ranked-awg1-current"); case "$r" in "$c"/ranked-awg1-generation-*) ;; *) stop RANKED_ROOT;; esac
 add "$r" d; add "$c/ranked-awg1-current" l
 now=$(date +%s)
 for name in working-awg1-latest.tsv ranked-awg1-latest.tsv ranked-awg1-quality-latest.tsv candidate-pool-awg1-latest.tsv; do
  p="$c/$name"
  if [ "$name" = working-awg1-latest.tsv ]; then add "$p" f; else
   [ "$(readlink "$p")" = "ranked-awg1-current/$name" ] || stop RANKED_ALIAS
   add "$p" l; add "$r/$name" f
  fi
  local actual; actual=$(resolve "$p"); if [ "$name" = working-awg1-latest.tsv ]; then [ "$actual" = "$p" ] || stop AUX_PATH; else [ "$actual" = "$r/$name" ] || stop AUX_PATH; fi; parents "$actual"; age=$((now-$(stat -c %Y "$actual"))); [ "$age" -ge -60 ] && [ "$age" -le 129600 ] || stop AUX_AGE
  refs=$(awk -F '\t' 'NR==1 {for(i=1;i<=NF;i++) if($i=="config_path"||$i=="config_file") {if(c) exit 2;c=i} next} {if(!c||$c!~/^\//||$c!~/\.conf$/) exit 2;print $c} END {if(!c||NR<2) exit 2}' "$actual") || stop AUX_TABLE
  oldifs=$IFS; IFS='
'; set -f
  for ref in $refs; do
   valid "${ref#/}"
   case "$ref" in /var/lib/router-egress-recovery/generations/*) ref="/tmp/${ref#/var/}";; esac
   p=${ref#/}; [ -f "$p" ] || stop AUX_MISSING
   local dep; dep=$(resolve "$p")
   case "$dep" in root/hmn/configs/*) ;; "$g"/configs/egress[1-5].conf) add "$g" d; add "$g/configs" d; add "$dep" f;; *) stop AUX_EXTERNAL;; esac
  done
  set +f; IFS=$oldifs
 done
}
# The direct source is absent in healthy mode and mandatory only in all-exhausted mode.
# Parse only the two literal state fields; never execute state contents or print values.
direct_consistency(){ local w d present
 w=etc/router-wgpay-watcher-topology/state.kv; d=etc/router-wgpay-direct/state.kv
 present=0; if [ -e "$d" ] || [ -L "$d" ]; then present=1; fi
 awk -F= -v present="$present" '
  $1=="healthy_slots" {h++; healthy=$2; if(NF!=2) bad=1}
  $1=="direct_required" {r++; required=$2; if(NF!=2) bad=1}
  END {
   if(bad || h!=1 || r>1) exit 1
   if(present==1) exit !(healthy=="" && r==1 && required=="true")
   if(healthy=="" || (r==1 && required!="false")) exit 1
   n=split(healthy,a,","); for(i=1;i<=n;i++) {if(a[i]!~/^egress[1-5]$/ || seen[a[i]]++) exit 1}
  }' "$w" || stop DIRECT_WATCHER_INCONSISTENT
 if [ "$present" = 1 ]; then
  awk -F= '$1=="direct_required" {r++; if(NF!=2 || $2!="true") bad=1} $1=="healthy_slots" {h++; if(NF!=2 || $2!="") bad=1} END {exit !(r==1 && h==1 && !bad)}' "$d" || stop DIRECT_SOURCE_INCONSISTENT
 fi
}
select_paths(){ local p hostkeys=0
 for p in etc/config/network etc/config/system etc/config/dropbear; do add "$p" f; done
 add etc/dropbear d
 for p in etc/dropbear/dropbear_*_host_key; do [ -e "$p" ] || [ -L "$p" ] || continue; add "$p" f; hostkeys=$((hostkeys+1)); done
 [ "$hostkeys" -gt 0 ] || stop HOST_KEYS
 opt etc/dropbear/authorized_keys f
 ssh_trust root/.ssh
 add "root/.ssh/github_wg_paid_vm${VM}_ed25519" f
 add "root/.ssh/github_wg_paid_vm${VM}_ed25519.pub" f
 case "$VM" in
 100)
  for p in etc/router-wgpay-peer-state/registry.tsv etc/router-wgpay-peer-state/peers.conf etc/router-wgpay-peer-state/canonical.conf etc/router-wgpay-peer-state/router_egress_activity.nft; do add "$p" f; done
  add etc/router-wgpay-peer-state/receipts d
  for p in etc/router-wgpay-peer-state/receipts/*.kv; do [ -e "$p" ] || [ -L "$p" ] || continue; add "$p" f; done
  for p in etc/router-wgpay-selector.d/peers.conf etc/router-wgpay-selector.d/canonical.conf; do opt "$p" f; done
  add etc/wireguard d
  for p in etc/wireguard/*; do [ -e "$p" ] || [ -L "$p" ] || continue
   case "${p##*/}" in *.key|*.pub|*.conf|*.priv) add "$p" f;; *) stop WG_UNKNOWN_MEMBER;; esac
  done
  ;;
 101)
  add root/hmn/hmn.env f; provider root/hmn/configs
  for p in etc/router-egress-recovery/state.kv etc/router-egress-recovery/quarantine.tsv etc/router-egress-recovery/exit-catalog-bindings.tsv etc/router-egress-slots.d/slots.conf etc/router-wgpay-fallback/state.kv etc/router-wgpay-watcher-topology/state.kv etc/router-wgpay-topology-delivery/state.kv etc/router-wgpay-topology-delivery/id_ed25519 etc/router-egress-zero-healthy-bootstrap/state.kv; do add "$p" f; done
  opt etc/router-wgpay-direct/state.kv f
  direct_consistency
  for p in etc/router-egress-recovery/events.tsv etc/router-wgpay-fallback/ack.kv etc/router-wgpay-topology-delivery/pending.kv etc/router-wgpay-topology-delivery/last-ack.kv etc/router-wgpay-topology-delivery/last-delivered.kv etc/router-wgpay-topology-delivery/id_ed25519.pub etc/router-egress-provider-direct/state.kv; do opt "$p" f; done
  aux
  ;;
 esac
}
# Do not hide a selector failure inside a pipeline. The selected path set stays in RAM.
select_sorted(){ local raw; raw=$(select_paths) || stop SELECTION; printf '%s\n' "$raw" | sort -u; }
# BusyBox/GNU stat formatting uses actual tab characters passed below; no filenames are printed to public output.
TAB=$(printf '\t')
meta(){ stat -c "%a${TAB}%u${TAB}%g${TAB}%s${TAB}%Y${TAB}%i${TAB}%d${TAB}%Z${TAB}%h" "$1"; }
scan_paths(){ local list p m kind extra n size; list=$1; n=0; size=0
 # POSIX read via here-doc avoids pipeline status ambiguity.
 while IFS= read -r p; do
  [ -n "$p" ] || stop EMPTY_PATH; parents "$p"; m=$(meta "$p") || stop STAT
  if [ -L "$p" ]; then kind=link; extra=$(readlink "$p"); valid "${extra#/}";
  elif [ -d "$p" ]; then kind=dir; extra=-
  elif [ -f "$p" ]; then kind=file; [ "$(stat -c %h "$p")" = 1 ] || stop HARDLINK; extra=$(sha256sum "$p") || stop DIGEST; extra=${extra%% *}; local fsize; fsize=$(stat -c %s "$p") || stop STAT; size=$((size+fsize))
  else stop TYPE; fi
  [ "$(meta "$p")" = "$m" ] || stop CHANGED
  n=$((n+1)); [ "$n" -le 12000 ] && [ "$((size+n*1024))" -lt 536870912 ] || stop BOUND
  printf '%s\t%s\t%s\t%s\n' "$p" "$kind" "$m" "$extra"
 done <<EOF
$list
EOF
}
# Explicit subshell errexit: command substitution otherwise differs between bash/ash.
paths=$(set -e; select_sorted) || stop SELECTION
[ "${#paths}" -lt 2000000 ] || stop PATH_BOUND
before=$(set -e; scan_paths "$paths") || stop INVENTORY
if [ "$ACTION" = scan ]; then printf '%s\n' "$before"; exit 0; fi
# No tar on target: stream exactly the selected regular files through an open
# descriptor. Directories/symlinks are metadata-only, synthesized on VM130.
printf '%s\n' "$before"
printf '%s\n' 'DR2B_FILE_STREAM_V2'
while IFS="$TAB" read -r p kind mode uid gid size mtime ino dev ctime nlink extra; do
 [ "$kind" = file ] || continue
 parents "$p"; [ -f "$p" ] && [ ! -L "$p" ] || stop LEAF_TYPE
 expected=$(printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s' "$mode" "$uid" "$gid" "$size" "$mtime" "$ino" "$dev" "$ctime" "$nlink")
 [ "$(meta "$p")" = "$expected" ] || stop LEAF_CHANGED
 exec 3< "$p" || stop LEAF_OPEN
 fdpath="/proc/$$/fd/3"
 [ "$(stat -L -c "%a${TAB}%u${TAB}%g${TAB}%s${TAB}%Y${TAB}%i${TAB}%d${TAB}%Z${TAB}%h" "$fdpath")" = "$expected" ] || stop LEAF_FD_CHANGED
 printf 'FILE\t%s\n' "$p"
 cat <&3 || stop LEAF_READ
 [ "$(stat -L -c "%a${TAB}%u${TAB}%g${TAB}%s${TAB}%Y${TAB}%i${TAB}%d${TAB}%Z${TAB}%h" "$fdpath")" = "$expected" ] || stop LEAF_FD_CHANGED_AFTER
 exec 3<&-
 parents "$p"; [ "$(meta "$p")" = "$expected" ] || stop LEAF_CHANGED_AFTER
done <<EOF
$before
EOF
paths2=$(set -e; select_sorted) || stop SELECTION_AFTER
[ "$paths2" = "$paths" ] || stop MEMBERS_CHANGED
after=$(set -e; scan_paths "$paths2") || stop INVENTORY_AFTER
[ "$before" = "$after" ] || stop SOURCE_CHANGED

printf '%s\n' DR2B_FILE_STREAM_END_V2
