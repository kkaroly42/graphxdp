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
    Stage(0) cls;
    Stage(1) dns;
    Stage(2) udp;
    Stage(3) other;
    Stage(4) tail;

    apply {
        cls.apply(m);
        if (h.ipv4.isValid() && h.ipv4.protocol == 17 && m.flow_id == 53) {
            dns.apply(m);
        } else if (h.ipv4.isValid() && h.ipv4.protocol == 17) {
            udp.apply(m);
        } else {
            other.apply(m);
        }
        tail.apply(m);
        if (std.recirc_req == 1 && std.pass == 0) { std.recirc = 1; }
    }
}

GraphXDP(Parse(), Route()) main;
