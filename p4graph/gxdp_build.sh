#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
PROG=$1; OUT=$2; shift 2
base=$(basename "${PROG%.p4}")
mkdir -p "$OUT"
P4C_TREE=${P4C_TREE:-$HOME/p4c}
P4C_GXDP=${P4C_GXDP:-$P4C_TREE/build/backends/ebpf/p4c-ebpf}
EXTRA=()
if [ -z "${GXDP_NO_SHARED_PARSE:-}" ]; then
  [ -x "$P4C_GXDP" ] || { echo "gxdp_build: $P4C_GXDP not found (set P4C_GXDP, or GXDP_NO_SHARED_PARSE=1)" >&2; exit 1; }
  python3 "$HERE/gxdp_dispc.py" "$PROG" -o "$OUT" --emit-contract "$OUT/gxdp_contract.p4" "$@"
  "$P4C_GXDP" --target graphxdp-v2 --arch filter -I "$P4C_TREE/backends/ebpf/p4include" \
      -I "$(dirname "$PROG")" -I "$HERE/p4include" "$OUT/gxdp_contract.p4" -o "$OUT/gxdp_contract.c" 2> "$OUT/gxdp_contract.p4c.log" \
      || { cat "$OUT/gxdp_contract.p4c.log" >&2; echo "gxdp_build: contract compile failed" >&2; exit 1; }
  grep -q 'define GXDP_HDR_ID' "$OUT/gxdp_contract.h" || { echo "gxdp_build: the contract parser cannot be shared (value set / non-flat headers)" >&2; exit 1; }
  EXTRA=(--contract-h "$OUT/gxdp_contract.h")
fi
python3 "$HERE/gxdp_dispc.py" "$PROG" -o "$OUT" "${EXTRA[@]}" "$@"
CLANG=${CLANG:-clang}
$CLANG -O2 -g -Wall -Wno-unused-label -Wno-unused-variable -Wno-unused-but-set-variable -Wno-parentheses-equality -target bpf -D__TARGET_ARCH_x86 \
  -I"$OUT" -I"$HERE/rt" ${BPF_CFLAGS:-} -c "$OUT/$base.c" -o "$OUT/$base.o"
echo "gxdp_build: $OUT/$base.o ($(stat -c %s "$OUT/$base.o") bytes)${EXTRA:+  shared parse id $(grep -o 'GXDP_HDR_ID 0x[0-9a-f]*' "$OUT/gxdp_contract.h" | awk '{print $2}')}"
