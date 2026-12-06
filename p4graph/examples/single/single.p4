// SPDX-License-Identifier: Apache-2.0
#include "graphxdp.p4"
#include "nf_meta.p4"

header ethernet_t { bit<48> dst; bit<48> src; bit<16> etherType; }
struct headers_t { ethernet_t eth; }

parser Parse(packet_in pkt, out headers_t h) {
    state start { pkt.extract(h.eth); transition accept; }
}

control Route(inout headers_t h, inout nf_meta_t m, inout gxdp_std_t std) {
    Stage(0) s0;
    apply {
        s0.apply(m);
        if (std.recirc_req == 1 && std.pass == 0) { std.recirc = 1; }
    }
}

GraphXDP(Parse(), Route()) main;
