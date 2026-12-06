#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -u
cd "$(dirname "$0")/.."
_UHOME=$(getent passwd "${SUDO_USER:-$USER}" | cut -d: -f6)
P4C_TREE="${P4C_TREE:-$_UHOME/p4c}"
P4C="${P4C:-$P4C_TREE/build/backends/ebpf/p4c-ebpf}"
P4INC="$P4C_TREE/backends/ebpf/p4include"; SAMPLES="$P4C_TREE/testdata/p4_16_samples"
ATTACH_EXT="${ATTACH_EXT:-$PWD/build/attach_ext}"
CTL="python3 tools/gxdp_ctl.py"
BASE="-O2 -g -target bpf -D__TARGET_ARCH_x86 -I/usr/include -I/usr/include/x86_64-linux-gnu"
PINDIR=/sys/fs/bpf/xdp_pipeline; DISP=/sys/fs/bpf/_sps_disp; SLOT="$PINDIR/_sps_slot"
WORK=build/sp_samples; OUT=results/sp_samples.csv
log(){ echo "[sps] $*"; }
u32le(){ printf '%02x %02x %02x %02x' $(($1&255)) $((($1>>8)&255)) $((($1>>16)&255)) $((($1>>24)&255)); }
cleanup(){ rm -f "$SLOT" "${SLOT}_link" "$DISP" 2>/dev/null; rm -rf "$PINDIR" 2>/dev/null; }
trap cleanup EXIT
rm -rf "$WORK"; mkdir -p "$WORK" results
python3 gen_dispatcher.py 1 > "$WORK/disp.c"

did=""
load_disp(){ cleanup; mkdir -p "$PINDIR"; bpftool prog load "$1" "$DISP" type xdp pinmaps "$PINDIR" || return 1
  did=$(bpftool prog show pinned "$DISP" --json | jq -r .id)
  bpftool map update pinned "$PINDIR/stage_ctl" key hex $(u32le 0) value hex $(u32le 1); }
retval(){ bpftool prog run pinned "$DISP" data_in "$1" repeat 1 2>&1 | grep -oiE "(return value|retval):? *[0-9]+" | grep -oE "[0-9]+" | head -1; }
extract(){ local n=0; while read -r rest; do echo "$rest"|tr -d ' '|xxd -r -p > "$2/pkt_$n.bin"; n=$((n+1)); done < <(grep -E "^packet " "$1" | sed -E 's/^packet [0-9]+ //'); echo $n; }
expected(){ grep -E "^(packet|expect) " "$1" | awk '{print $1}' | awk 'BEGIN{v=""} {if($1=="packet"){if(prev=="packet")v=v"1"; prev="packet"} else {v=v"2"; prev="expect"}} END{if(prev=="packet")v=v"1"; print v}'; }
replay(){
  load_disp "$3/disp.o" || { echo LOADFAIL; return; }
  "$ATTACH_EXT" "$1" "$did" stage_0 "$SLOT" "$PINDIR/$2" >"$3/attach_replay.log" 2>&1 || true
  [ -e "$SLOT" ] || { echo ATTACHFAIL; return; }
  $CTL --json table init pipe "$2" "$3/$2.h" >"$3/init.json" 2>"$3/init.err"
  $CTL --json stf apply pipe "$2" "$SAMPLES/$2.stf" >"$3/apply.json" 2>"$3/ctl.err"
  local act="" i; for ((i=0;i<$4;i++)); do act="$act$(retval "$3/pkt_$i.bin")"; done; echo "$act"; }

echo "program,compiled,contract,attached,has_stf,expected,actual,fidelity,actual_no_own_parser,shared_parse_proven" > "$OUT"
nc=0; na=0; nf=0; nstf=0; nsh=0; nshm=0; total=0
for p4 in "$SAMPLES"/*_ebpf.p4; do
  n=$(basename "$p4" .p4); d="$WORK/$n"; mkdir -p "$d"; total=$((total+1))
  comp=FAIL; contract=-; att=-; hs=no; exp=-; act=-; fid=-; actnf=-; shp=-
  if "$P4C" --target graphxdp --arch filter -I "$P4INC" "$p4" -o "$d/$n.c" >"$d/p4c.log" 2>&1 &&
     clang $BASE -Ibpf -I"$d" -c "$d/$n.c" -o "$d/$n.o" 2>"$d/clang.log"; then comp=ok; nc=$((nc+1)); fi
  if [ $comp = ok ]; then
    cp "$d/$n.h" "$d/gxdp_contract.h"
    if clang $BASE -I"$d" -Ibpf -DMAX_STAGES=1 -c "$WORK/disp.c" -o "$d/disp.o" 2>"$d/disp.log"; then contract=own
    else rm -f "$d/gxdp_contract.h"; clang $BASE -Ibpf -DMAX_STAGES=1 -c "$WORK/disp.c" -o "$d/disp.o" 2>>"$d/disp.log" && contract=default; fi
    att=REJECTED
    if load_disp "$d/disp.o" 2>"$d/load.log"; then
      "$ATTACH_EXT" "$d/$n.o" "$did" stage_0 "$SLOT" "$PINDIR/$n" >"$d/attach.log" 2>&1 || true
      [ -e "$SLOT" ] && { att=ATTACHED; na=$((na+1)); }
    else att=DISP_LOAD_FAIL; fi
  fi
  if [ "$att" = ATTACHED ] && [ -f "$SAMPLES/$n.stf" ]; then
    hs=yes; nstf=$((nstf+1)); npk=$(extract "$SAMPLES/$n.stf" "$d"); exp=$(expected "$SAMPLES/$n.stf")
    act=$(replay "$d/$n.o" "$n" "$d" "$npk"); fid=FAIL; [ "$exp" = "$act" ] && { fid=PASS; nf=$((nf+1)); }
    if [ $contract = own ] && grep -q 'else if (!gxdp_parse(skb, &' "$d/$n.c"; then
      sed -E 's/else if \(!gxdp_parse\(skb, &[A-Za-z_0-9]+, &gx_parsed_len\)\)/else if (1)/' "$d/$n.c" > "$d/${n}_noparse.c"
      grep -q 'else if (1)' "$d/${n}_noparse.c" || { log "$n: could not compile the parser out"; }
      if clang $BASE -Ibpf -I"$d" -c "$d/${n}_noparse.c" -o "$d/${n}_noparse.o" 2>"$d/clang_np.log"; then
        actnf=$(replay "$d/${n}_noparse.o" "$n" "$d" "$npk")
        if [ "$actnf" = "$exp" ]; then
          case "$exp" in *2*) shp=yes; nsh=$((nsh+1));; *) shp=vacuous;; esac
        else shp=NO; fi
        case "$exp" in *2*) nshm=$((nshm+1));; esac
      fi
    fi
  fi
  printf "  %-26s compiled=%-4s contract=%-7s %-9s stf=%-3s exp=%-10s act=%-10s %-4s noparser=%-10s shared=%s\n" "$n" $comp $contract "$att" $hs "$exp" "$act" "$fid" "$actnf" "$shp"
  echo "$n,$comp,$contract,$att,$hs,$exp,$act,$fid,$actnf,$shp" >> "$OUT"
done
log "compiled $nc/$total  attached $na/$total  fidelity $nf/$nstf  shared parse proven $nsh/$nshm (samples with a passing packet)"
log "wrote $OUT"
