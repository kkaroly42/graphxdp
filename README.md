# GraphXDP

A p4c backend that compiles P4 programs into hot-swappable stages of a network-function graph running in one XDP program.

Code for the paper *Compiling P4 to Hot-Swappable NF Graph Stages* (EuroP4 2026, [doi:10.1145/3843192.3856166](https://doi.org/10.1145/3843192.3856166)).

Tested on Ubuntu 24.04, Linux 6.8, clang 18, libbpf 1.3, bpftool 7.4.

## Build

```sh
sudo apt-get install -y git cmake ninja-build g++ bison flex libfl-dev libgc-dev libboost-dev \
     libboost-iostreams-dev libboost-graph-dev pkg-config python3 clang llvm libbpf-dev libelf-dev \
     zlib1g-dev jq xxd linux-tools-common linux-tools-$(uname -r)

# p4c with the graphxdp target
git clone https://github.com/p4lang/p4c.git ~/p4c
cd ~/p4c && git checkout 338913956e050076e41c334152f6397a2a686bca && git submodule update --init --recursive
git apply /path/to/graphxdp/p4c/graphxdp-p4c.patch
cp /path/to/graphxdp/p4c/runtime/* backends/ebpf/runtime/
mkdir build && cd build
cmake .. -G Ninja -DCMAKE_BUILD_TYPE=Release -DENABLE_BMV2=OFF -DENABLE_DPDK=OFF -DENABLE_UBPF=OFF \
      -DENABLE_P4TC=OFF -DENABLE_P4C_GRAPHS=OFF -DENABLE_GTESTS=OFF -DENABLE_DOCS=OFF -DENABLE_TEST_TOOLS=OFF
ninja p4c-ebpf p4test

# the helper that puts a stage into a slot
cd /path/to/graphxdp
mkdir -p build && gcc -O2 -o build/attach_ext tools/attach_ext.c -lbpf -lelf -lz
```

The scripts look for p4c in `~/p4c`; set `P4C_TREE` if it is somewhere else.

## Compile a P4 program to a stage

```sh
~/p4c/build/backends/ebpf/p4c-ebpf --target graphxdp --arch filter \
    -I ~/p4c/backends/ebpf/p4include p4/acl.p4 -o build/acl.c
clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I/usr/include/x86_64-linux-gnu -Ibpf -Ibuild -c build/acl.c -o build/acl.o
```

## Tests (as root)

```sh
bash tests/samples.sh         # p4c's eBPF samples as stages: compile, attach, reference verdicts
bash tests/shared_parse.sh    # stages work on the dispatcher's parse
bash tests/xdp_model.sh       # programs with a deparser
bash tests/recirculation.sh   # a P4 program that asks for another pass
```

## What is where

| path | what |
|---|---|
| `p4c/` | the patch for p4c (commit 338913956e) and its two runtime headers |
| `gen_dispatcher.py` | generates the dispatcher for N slots |
| `bpf/` | stage interface (`stage_abi.h`), the dispatcher's header contract, stages written in C |
| `p4/` | stages written in P4 |
| `tools/` | `attach_ext.c` (stage into a slot), `gxdp_ctl.py` (tables, slots, counters), small helpers |
| `tests/` | the tests above |
| `p4graph/` | the dispatcher written in P4 instead of generated; see its [README](p4graph/README.md) |

## License

Apache-2.0, see [LICENSE](LICENSE). Our code that runs in the kernel (the files marked `GPL-2.0-only OR Apache-2.0`, and the generated dispatchers) can also be used under GPL-2.0, see [LICENSE.GPL-2.0](LICENSE.GPL-2.0).

The p4c patch and `p4c_xdp_shim.h` contain code from [p4c](https://github.com/p4lang/p4c) (Apache-2.0).
