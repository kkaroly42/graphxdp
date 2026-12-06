# The graph written in P4

Here the dispatcher itself is a P4 program: the graph, its routing rules and the fields its functions share (`nf_meta.p4`). Stages for it are compiled with `--target graphxdp-v2`.

Needs `p4c-ebpf` and `p4test` from the patched p4c (see the main README). Run from this directory.

## 1. Build the demo graph and its functions

```sh
export P4C_TREE=$HOME/p4c
export P4TEST=$P4C_TREE/build/backends/p4test/p4test
export BPF_CFLAGS="-I/usr/include -I/usr/include/x86_64-linux-gnu"
BPF="clang -O2 -g -target bpf -D__TARGET_ARCH_x86 $BPF_CFLAGS"
./gxdp_build.sh examples/demo/demo.p4 build/demo -I $P4C_TREE/p4include        # the graph (dispatcher), from P4
for s in cls_nf decap_nf ids_nf drop_nf; do                                    # functions written in C
  $BPF -Ibuild/demo -Istages -Irt -c stages/$s.c -o build/$s.o; done
$P4C_TREE/build/backends/ebpf/p4c-ebpf --target graphxdp-v2 -I $P4C_TREE/backends/ebpf/p4include \
    -I examples/demo stages/cls.p4 -o build/cls_p4.c                           # a function written in P4
$BPF -Ibuild -Irt -Ibuild/demo -c build/cls_p4.c -o build/cls_p4.o
gcc -O2 -o attach_ext attach_ext.c -lbpf -lelf -lz                             # helper that fills a slot
python3 ../tools/mkpkts.py build/pkts                                          # test packets
```

## 2. Start the graph (as root from here on)

```sh
PIN=/sys/fs/bpf/gxdp; CTL="python3 ../tools/gxdp_ctl.py"
mkdir -p $PIN
bpftool prog load build/demo/demo.o $PIN/disp_prog type xdp pinmaps $PIN/disp
ID=$(bpftool prog show pinned $PIN/disp_prog --json | jq -r .id)
for i in 0 1 2 3 4 5; do $CTL --pindir $PIN/disp stage enable $i; done
./attach_ext build/cls_p4.o   $ID stage_0 $PIN/disp/s0 $PIN/disp/cls      # classifier (P4) into slot 0
./attach_ext build/decap_nf.o $ID stage_1 $PIN/disp/s1 $PIN/disp/decap
./attach_ext build/ids_nf.o   $ID stage_4 $PIN/disp/s4 $PIN/disp/ids
```

## 3. Rules (can be changed at any time)

```sh
$CTL --pindir $PIN table add pipe disp tenant action to_tenant key 10 data 1   # dst 10.x.x.x -> tenant 1
$CTL --pindir $PIN table add pipe disp route action to_node key 1 1 0 data 2   # tenant 1, dns   -> slot 2
$CTL --pindir $PIN table add pipe disp route action to_node key 1 2 0 data 3   # tenant 1, web   -> slot 3
$CTL --pindir $PIN table add pipe disp route action to_node key 1 3 0 data 4   # tenant 1, other -> slot 4
```

## 4. Try it without a network

```sh
bpftool prog run pinned $PIN/disp_prog data_in build/pkts/t1_dns.bin repeat 1    # return value 2 = passed
bpftool prog run pinned $PIN/disp_prog data_in build/pkts/unknown.bin repeat 1   # return value 1 = dropped
for i in 0 1 2 3 4 5; do $CTL --pindir $PIN/disp stage hits $i; done             # packets seen per slot
```

## 5. On an interface (here a veth pair)

```sh
ip link add gx0 type veth peer name gx1 && ip link set gx0 up && ip link set gx1 up
ip link set dev gx1 xdp pinned $PIN/disp_prog
python3 ../tools/send.py gx0 build/pkts/t1_web.bin 1000
for i in 0 3 5; do $CTL --pindir $PIN/disp stage hits $i; done
```

## 6. Replace a function while traffic flows

```sh
rm $PIN/disp/s0 $PIN/disp/s0_link                                           # slot 0 falls back to its stub
./attach_ext build/cls_nf.o $ID stage_0 $PIN/disp/s0 $PIN/disp/cls_c        # the C classifier takes over
```

## 7. Stop

```sh
ip link del gx0
rm -rf $PIN
```

## What is where

| path | what |
|---|---|
| `gxdp_build.sh`, `gxdp_dispc.py`, `gxdp_meta.py` | P4 graph -> dispatcher (kernel object) |
| `p4include/`, `rt/` | the P4 architecture of a graph, the dispatcher runtime |
| `examples/*/` | graphs; `nf_meta.p4` next to each = the fields its functions share |
| `stages/` | functions, in P4 (`cls.p4`, `acl.p4`) and in C |
| `attach_ext.c` | puts a function into a slot; refuses one built for another graph |
