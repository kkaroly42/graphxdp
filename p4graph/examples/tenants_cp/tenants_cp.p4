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
    @gxdp_tenant("A") Stage(0) cls_A;
    @gxdp_tenant("A") Stage(1) acl_A;
    @gxdp_tenant("A") Stage(2) web_A;
    @gxdp_tenant("B") Stage(3) cls_B;
    @gxdp_tenant("B") Stage(4) acl_B;

    action to_tenant(bit<8> t) { std.tenant = t; }
    action to_node(bit<8> n)   { std.next = n; }
    action drop()              { std.drop = 1; }

    table tenant {
        key = { h.ipv4.dst[31:24] : exact; }
        actions = { to_tenant; drop; }
        default_action = drop();
        size = 16;
    }

    @gxdp_tenant("A") table route_A {
        key = { m.class : exact; m.suspicious : exact; }
        actions = { to_node; NoAction; }
        default_action = NoAction();
        size = 64;
    }

    @gxdp_tenant("B") table route_B {
        key = { m.class : exact; }
        actions = { to_node; NoAction; }
        default_action = NoAction();
        size = 64;
    }

    apply {
        if (!h.ipv4.isValid()) { std.drop = 1; return; }
        if (!tenant.apply().hit) { return; }
        if (std.tenant == 1) {
            cls_A.apply(m);
            acl_A.apply(m);
            route_A.apply();
            if (std.next == 2) { web_A.apply(m); }
        } else if (std.tenant == 2) {
            cls_B.apply(m);
            route_B.apply();
            if (std.next == 4) { acl_B.apply(m); }
        }
    }
}

GraphXDP(Parse(), Route()) main;
