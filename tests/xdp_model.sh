#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -u
cd "$(dirname "$0")/.."
_UHOME=$(getent passwd "${SUDO_USER:-$USER}" | cut -d: -f6)
P4C_TREE="${P4C_TREE:-$_UHOME/p4c}"; P4C="$P4C_TREE/build/backends/ebpf/p4c-ebpf"
INC="-I $P4C_TREE/backends/ebpf/p4include -I $P4C_TREE/p4include"; SAMPLES="$P4C_TREE/testdata/p4_16_samples"
ATTACH_EXT="${ATTACH_EXT:-$PWD/build/attach_ext}"
BASE="-O2 -g -target bpf -D__TARGET_ARCH_x86 -I/usr/include -I/usr/include/x86_64-linux-gnu"
WORK=build/sp_xdp; PINDIR=/sys/fs/bpf/gxdp_spx; DISP=/sys/fs/bpf/_gxdp_spx_disp; OUT=results/sp_xdp.csv
log(){ echo "[spx] $*"; }
u32le(){ printf '%02x %02x %02x %02x' $(($1&255)) $((($1>>8)&255)) $((($1>>16)&255)) $((($1>>24)&255)); }
cleanup(){ rm -f "$PINDIR"/_slot* "$DISP" 2>/dev/null; rm -rf "$PINDIR" 2>/dev/null; }
trap cleanup EXIT
rm -rf "$WORK"; mkdir -p "$WORK" results
fails=0; total=0
echo "gate,check,expected,actual,result" > "$OUT"
check(){ total=$((total+1)); local r=PASS; [ "$3" = "$4" ] || { r=FAIL; fails=$((fails+1)); }
  printf "  %-3s %-70s %s\n" "$1" "$2" "$r"; [ $r = FAIL ] && printf "        expected=%s\n        actual  =%s\n" "$3" "$4"
  echo "$1,$2,$3,$4,$r" >> "$OUT"; }
noparse(){ sed -E 's/else if \(!gxdp_parse\(skb, &[A-Za-z_0-9]+, &gx_parsed_len\)\)/else if (1)/' "$1" > "$2"; grep -q 'else if (1)' "$2"; }
hexfile(){ echo "$1" | tr -d ' ' | xxd -r -p > "$2"; }
python3 gen_dispatcher.py 2 > "$WORK/disp.c"

did=""
load(){ cleanup; mkdir -p "$PINDIR"; bpftool prog load "$1" "$DISP" type xdp pinmaps "$PINDIR" || { log "dispatcher load FAILED"; exit 1; }
  did=$(bpftool prog show pinned "$DISP" --json | jq -r .id); }
attach(){
  "$ATTACH_EXT" "$2" "$did" stage_$1 "$PINDIR/_slot$1" "$PINDIR/s$1" > "$WORK/attach$1.log" 2>&1
  [ -e "$PINDIR/_slot$1" ] || { log "attach slot $1 FAILED:"; tail -25 "$WORK/attach$1.log"; return 1; }
  bpftool map update pinned "$PINDIR/stage_ctl" key hex $(u32le $1) value hex $(u32le 1); }
run(){
  local rv; rv=$(bpftool prog run pinned "$DISP" data_in "$1" data_out "$WORK/out.bin" repeat 1 2>&1 | grep -oiE "(return value|retval):? *[0-9]+" | grep -oE "[0-9]+" | head -1)
  echo "$rv $(xxd -p "$WORK/out.bin" | tr -d '\n')"; }
percpu_sum(){ bpftool map lookup pinned "$1" key hex $(u32le $2) --json | python3 -c '
import sys, json
j = json.load(sys.stdin)
def dec(b): return sum((int(x, 16) & 255) << (8 * i) for i, x in enumerate(b)) if isinstance(b, list) else int(b)
print(sum(dec(c["value"]) for c in j["values"]))'; }

build_stage(){
  local d="$WORK/$1"; mkdir -p "$d"
  "$P4C" --target graphxdp $INC "$2" -o "$d/$1.c" 2>"$d/p4c.log" || { log "p4c FAILED on $2"; cat "$d/p4c.log"; exit 1; }
  clang $BASE -Ibpf -I"$d" -c "$d/$1.c" -o "$d/$1.o" || { log "stage $1 compile FAILED"; exit 1; }
  noparse "$d/$1.c" "$d/${1}_np.c" && clang $BASE -Ibpf -I"$d" -c "$d/${1}_np.c" -o "$d/${1}_np.o" || { log "$1: no-parser build FAILED"; exit 1; }
  cp "$d/$1.h" "$d/gxdp_contract.h"
  clang $BASE -I"$d" -Ibpf -DMAX_STAGES=2 -DCOUNT_INGRESS -c "$WORK/disp.c" -o "$d/disp.o" || { log "$1: contract dispatcher compile FAILED"; exit 1; }; }

for s in xdp_vlan_push_pop_ebpf-kernel xdp_dec_ttl_ebpf-kernel; do
  n=${s%_ebpf-kernel}; build_stage $n "$SAMPLES/$s.p4"; d="$WORK/$n"
  grep -c 'gxdp_deparse' "$d/$n.c" > /dev/null || { log "$n: no deparser helper emitted"; exit 1; }
  for variant in "" _np; do
    g=X1; [ -n "$variant" ] && g=X2
    load "$d/disp.o"; attach 0 "$d/$n$variant.o" || exit 1
    i=0; pk=""
    while read -r kind _ hex; do
      if [ "$kind" = packet ]; then pk="$hex"; fi
      if [ "$kind" = expect ]; then
        hexfile "$pk" "$WORK/in.bin"; exp="2 $(echo "$hex" | tr -d ' ' | tr 'A-F' 'a-f')"
        check $g "$n${variant:+ (own parser compiled out)}: STF packet $i -> expected bytes, XDP_PASS" "$exp" "$(run "$WORK/in.bin")"; i=$((i+1))
      fi
    done < <(grep -E "^(packet|expect) " "$SAMPLES/$s.stf")
    in=$(percpu_sum "$PINDIR/io_stats" 0); pr=$(percpu_sum "$PINDIR/io_stats" 3)
    check X5 "$n${variant:+ (no own parser)}: dispatcher parses == packets" "$in" "$pr"
  done
done

d="$WORK/xdp_vlan_push_pop"
TAGGED="00112233 445500aa bbccddee 8100002a 08004500 001c0001 00004011 7cce7f00 00017f00 00010035 01bb0008 ffeb"
UNTAG="00112233 445500aa bbccddee 08004500 001c0001 00004011 7cce7f00 00017f00 00010035 01bb0008 ffeb"
hexfile "$TAGGED" "$WORK/tagged.bin"; hexfile "$UNTAG" "$WORK/untagged.bin"
load "$d/disp.o"; attach 0 "$d/xdp_vlan_push_pop.o" && attach 1 "$d/xdp_vlan_push_pop_np.o" || exit 1
check X3 "pop then push (2nd stage has no parser): tagged packet comes back tagged" "2 $(echo $TAGGED | tr -d ' ')" "$(run "$WORK/tagged.bin")"
check X3 "push then pop (2nd stage has no parser): untagged packet comes back untagged" "2 $(echo $UNTAG | tr -d ' ')" "$(run "$WORK/untagged.bin")"
check X5 "two XDP-model stages: dispatcher parses == packets" "$(percpu_sum "$PINDIR/io_stats" 0)" "$(percpu_sum "$PINDIR/io_stats" 3)"

mkdir -p "$WORK/acl"
"$P4C" --target graphxdp --arch filter $INC p4/acl.p4 -o "$WORK/acl/acl.c" 2>/dev/null && clang $BASE -Ibpf -I"$WORK/acl" -c "$WORK/acl/acl.c" -o "$WORK/acl/acl.o" || { log "acl build FAILED"; exit 1; }
clang $BASE -Ibpf -DMAX_STAGES=2 -DCOUNT_INGRESS -c "$WORK/disp.c" -o "$WORK/disp_default.o" || exit 1
load "$WORK/disp_default.o"; attach 0 "$d/xdp_vlan_push_pop.o" && attach 1 "$WORK/acl/acl.o" || exit 1
ks=$(bpftool map show pinned "$PINDIR/s1/pipe_acl" --json | jq -r .bytes_key); key="35 00"; for ((i=2;i<ks;i++)); do key="$key 00"; done
drop=$(grep -E '#define PIPE_ACL_ACT_PIPE_DROP' "$WORK/acl/acl.h" | grep -oE '[0-9]+$'); allow=$(grep -E '#define PIPE_ACL_ACT_PIPE_ALLOW' "$WORK/acl/acl.h" | grep -oE '[0-9]+$')
bpftool map update pinned "$PINDIR/s1/pipe_acl" key hex $key value hex $(u32le $drop)
bpftool map update pinned "$PINDIR/s1/pipe_acl_defaultAction" key hex $(u32le 0) value hex $(u32le $allow)
T53="00112233 445500aa bbccddee 8100002a 08004500 001c0001 00004011 7cce7f00 00017f00 000104d2 00350008 ffeb"
hexfile "$T53" "$WORK/t53.bin"
check X4 "tagged dport 53: VLAN popped, ACL re-derives from the new packet -> dropped" "1" "$(run "$WORK/t53.bin" | awk '{print $1}')"
T80="00112233 445500aa bbccddee 8100002a 08004500 001c0001 00004011 7cce7f00 00017f00 000104d2 00500008 ffeb"
hexfile "$T80" "$WORK/t80.bin"
check X4 "tagged dport 80: VLAN popped, ACL allows, packet leaves untagged" "2 $(echo "$T80" | tr -d ' ' | sed 's/8100002a//')" "$(run "$WORK/t80.bin")"

log "RESULT: $((total-fails)) / $total passed -> $OUT"
[ $fails -eq 0 ]
