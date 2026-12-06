#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -u
cd "$(dirname "$0")/.."
_UHOME=$(getent passwd "${SUDO_USER:-$USER}" | cut -d: -f6)
P4C_TREE="${P4C_TREE:-$_UHOME/p4c}"
P4C="$P4C_TREE/build/backends/ebpf/p4c-ebpf"
INC="$P4C_TREE/backends/ebpf/p4include"
SHIM_DIR="$P4C_TREE/backends/ebpf/runtime"
ATTACH_EXT="${ATTACH_EXT:-$PWD/build/attach_ext}"
B="-O2 -g -target bpf -D__TARGET_ARCH_x86 -I/usr/include -I/usr/include/x86_64-linux-gnu"
PINDIR=/sys/fs/bpf/xdp_pipeline
DISP=/sys/fs/bpf/_rc_disp
SLOT="$PINDIR/_rc_slot"
CYCLES="${CYCLES:-1 2 4}"
log(){ echo "[recirc] $*"; }
u32le(){ printf '%02x %02x %02x %02x' $(($1&255)) $((($1>>8)&255)) $((($1>>16)&255)) $((($1>>24)&255)); }
cleanup(){ rm -f "$SLOT" "${SLOT}_link" "$DISP" 2>/dev/null; rm -rf "$PINDIR" 2>/dev/null; }
trap cleanup EXIT

d=build/recirc; rm -rf "$d"; mkdir -p "$d"
cp "$SHIM_DIR/p4c_xdp_shim.h" "$d/"; cp bpf/stage_abi.h "$d/"
"$P4C" --target graphxdp --arch filter -I "$INC" p4/recirc.p4 -o "$d/recirc.c" 2>"$d/p4c.log" \
  || { log "p4c FAIL (see $d/p4c.log)"; exit 1; }
clang $B -I"$d" -c "$d/recirc.c" -o "$d/recirc.o" 2>"$d/clang.log" \
  || { log "clang FAIL (see $d/clang.log)"; exit 1; }
log "built stage $d/recirc.o"

mkdir -p build
mk_pkt(){
  printf 'ffffffffffff000000000001%s%0100d' "$1" 0 | xxd -r -p > "$2"; }
mk_pkt 88b5 build/pkt_mark.bin
mk_pkt 0800 build/pkt_plain.bin

did=""
load_disp(){
  rm -f "$SLOT" "${SLOT}_link"; rm -rf "$DISP" "$PINDIR"; mkdir -p "$PINDIR"
  python3 gen_dispatcher.py 4 > build/_rc_disp.c
  clang $B -DMAX_STAGES=4 -DMAX_CYCLES=$1 -Ibpf -c build/_rc_disp.c -o build/_rc_disp.o 2>build/_rc_disp.log \
    || { log "disp compile FAIL (MAX_CYCLES=$1, see build/_rc_disp.log)"; exit 1; }
  bpftool prog load build/_rc_disp.o "$DISP" type xdp pinmaps "$PINDIR" 2>/dev/null
  did=$(bpftool prog show pinned "$DISP" --json | jq -r '.id')
  bpftool map update pinned "$PINDIR/stage_ctl" key hex $(u32le 0) value hex $(u32le 1) 2>/dev/null
  "$ATTACH_EXT" "$d/recirc.o" "$did" stage_0 "$SLOT" >build/_rc_attach.log 2>&1
  [ -e "$SLOT" ] || { log "attach FAILED (see build/_rc_attach.log)"; exit 1; }
}
read_hits(){
  local sum=0 b
  for b in $(bpftool map lookup pinned "$PINDIR/stage_hits" key hex $(u32le 0) --json 2>/dev/null \
             | jq -r 'if has("values") then .values[].value[0] else .value[0] end'); do
    sum=$(( sum + b ))
  done
  echo "$sum"; }
run_once(){ bpftool prog run pinned "$DISP" data_in "$1" repeat 1 --json 2>/dev/null | jq -r '.retval'; }

log "sweep MAX_CYCLES over: $CYCLES   (expect marked=K+1 passes, plain=1)"
printf "%-10s %-16s %-10s %-16s %-10s\n" "MAX_CYCLES" "marked_passes" "expect" "plain_passes" "expect"
allpass=1
for K in $CYCLES; do
  load_disp "$K"
  h0=$(read_hits); rmk=$(run_once build/pkt_mark.bin);  h1=$(read_hits); hmk=$((h1-h0))
  h0=$(read_hits); rpl=$(run_once build/pkt_plain.bin); h1=$(read_hits); hpl=$((h1-h0))
  emk=$((K+1))
  mflag="ok"; [ "$hmk" = "$emk" ] || { mflag="MISMATCH"; allpass=0; }
  pflag="ok"; [ "$hpl" = "1" ]   || { pflag="MISMATCH"; allpass=0; }
  printf "%-10s %-16s %-10s %-16s %-10s  [%s/%s] retval mk=%s pl=%s\n" \
    "$K" "$hmk" "$emk" "$hpl" "1" "$mflag" "$pflag" "$rmk" "$rpl"
  rm -f "$SLOT" "${SLOT}_link"
done
[ "$allpass" = 1 ] && log "FIDELITY PASS: compiled recirculating P4 drives the feedback edge; MAX_CYCLES bounds it." \
                    || log "FIDELITY FAIL: see mismatches above."
