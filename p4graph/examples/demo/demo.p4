// SPDX-License-Identifier: Apache-2.0
#include "graphxdp.p4"
#include "nf_meta.p4"

header ethernet_t { bit<48> dst; bit<48> src; bit<16> etherType; }
header vlan_t     { bit<3> pcp; bit<1> dei; bit<12> vid; bit<16> etherType; }
header ipv4_t {
    bit<4> version; bit<4> ihl; bit<8> tos; bit<16> totalLen; bit<16> id;
    bit<3> flags; bit<13> fragOffset; bit<8> ttl; bit<8> protocol; bit<16> hdrChecksum;
    bit<32> src; bit<32> dst;
}
header ports_t { bit<16> src; bit<16> dst; }
struct headers_t { ethernet_t eth; vlan_t vlan; ipv4_t ipv4; ports_t l4; }

parser Parse(packet_in pkt, out headers_t h) {
    state start { pkt.extract(h.eth);
                  transition select(h.eth.etherType) { 0x8100: vlan; 0x0800: ipv4; default: accept; } }
    state vlan  { pkt.extract(h.vlan);
                  transition select(h.vlan.etherType) { 0x0800: ipv4; default: accept; } }
    state ipv4  { pkt.extract(h.ipv4);
                  transition select(h.ipv4.protocol) { 6: l4; 17: l4; default: accept; } }
    state l4    { pkt.extract(h.l4); transition accept; }
}

control Route(inout headers_t h, inout nf_meta_t m, inout gxdp_std_t std) {
    Stage(0) cls;
    Stage(1) decap;
    Stage(2) dns_nf;
    Stage(3) web_nf;
    Stage(4) ids;
    Stage(5) tail;

    action to_tenant(bit<8> t) { std.tenant = t; }
    action drop()              { std.drop = 1; }
    action to_node(bit<8> n)   { std.next = n; }

    table tenant {
        key = { h.ipv4.dst[31:24] : exact; }
        actions = { to_tenant; drop; }
        default_action = drop();
        size = 16;
    }

    table route {
        key = { std.tenant : exact; m.class : exact; m.suspicious : exact; }
        actions = { to_node; }
        default_action = to_node(5);
        size = 256;
    }

    table reinspect_policy {
        key = { m.reinspect : exact; }
        actions = { to_node; }
        const entries = { 1 : to_node(0); }
        const default_action = to_node(255);
    }

    apply {
        if (!h.ipv4.isValid()) { std.drop = 1; return; }
        if (!tenant.apply().hit) { return; }
        cls.apply(m);
        if (std.tenant == 1 && std.pass == 0) {
            decap.apply(m);
            reinspect_policy.apply();
            if (std.next == 0) { std.recirc = 1; return; }
        }
        route.apply();
        switch (std.next) {
            2: { dns_nf.apply(m); }
            3: { web_nf.apply(m); }
            4: { ids.apply(m);
                 route.apply();
                 if (std.next == 3) { web_nf.apply(m); } }
        }
        tail.apply(m);
    }
}

GraphXDP(Parse(), Route()) main;
