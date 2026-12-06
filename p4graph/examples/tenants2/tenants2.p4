// SPDX-License-Identifier: Apache-2.0
#include "graphxdp.p4"
#include "nf_meta.p4"

header ethernet_t { bit<48> dst; bit<48> src; bit<16> etherType; }
header ipv4_t {
    bit<4> version; bit<4> ihl; bit<8> tos; bit<16> totalLen; bit<16> id;
    bit<3> flags; bit<13> fragOffset; bit<8> ttl; bit<8> protocol; bit<16> hdrChecksum;
    bit<32> src; bit<32> dst;
}
header ports_t { bit<16> src; bit<16> dst; }
struct headers_t { ethernet_t eth; ipv4_t ipv4; ports_t l4; }

parser Parse(packet_in pkt, out headers_t h) {
    state start { pkt.extract(h.eth);
                  transition select(h.eth.etherType) { 0x0800: ipv4; default: accept; } }
    state ipv4  { pkt.extract(h.ipv4);
                  transition select(h.ipv4.protocol) { 6: l4; 17: l4; default: accept; } }
    state l4    { pkt.extract(h.l4); transition accept; }
}

control Route(inout headers_t h, inout nf_meta_t m, inout gxdp_std_t std) {
    @gxdp_tenant("A") Stage(0) a0;
    @gxdp_tenant("A") Stage(1) a1;
    @gxdp_tenant("A") Stage(2) a2;
    @gxdp_tenant("A") Stage(3) a3;
    @gxdp_tenant("B") Stage(4) b0;
    @gxdp_tenant("B") Stage(5) b1;

    action to_tenant(bit<8> t) { std.tenant = t; }
    table tenant {
        key = { h.ipv4.dst[31:24] : exact; }
        actions = { to_tenant; NoAction; }
        const entries = { 10 : to_tenant(1); 192 : to_tenant(2); }
        const default_action = NoAction();
    }

    apply {
        if (!h.ipv4.isValid()) { std.drop = 1; return; }
        tenant.apply();
        if (std.tenant == 1) {
            a0.apply(m);
            if (h.l4.isValid() && h.l4.dst == 53) { a1.apply(m); } else { a2.apply(m); }
            a3.apply(m);
        } else if (std.tenant == 2) {
            b0.apply(m);
            b1.apply(m);
        } else {
            std.drop = 1;
        }
        if (std.recirc_req == 1 && std.pass == 0) { std.recirc = 1; }
    }
}

GraphXDP(Parse(), Route()) main;
