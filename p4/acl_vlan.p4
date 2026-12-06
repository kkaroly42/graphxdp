// SPDX-License-Identifier: Apache-2.0
#include <core.p4>
#include <ebpf_model.p4>

header ethernet_t { bit<48> dst; bit<48> src; bit<16> etherType; }
header ipv4_t {
    bit<4> version; bit<4> ihl; bit<8> tos; bit<16> totalLen; bit<16> id;
    bit<3> flags; bit<13> fragOffset; bit<8> ttl; bit<8> protocol; bit<16> hdrChecksum;
    bit<32> src; bit<32> dst;
}
header vlan_t { bit<3> pcp; bit<1> dei; bit<12> vid; bit<16> etherType; }
header ports_t { bit<16> src; bit<16> dst; }
struct headers_t { ethernet_t eth; vlan_t vlan; ipv4_t ipv4; ports_t l4; }

parser prs(packet_in p, out headers_t h) {
    state start { p.extract(h.eth); transition select(h.eth.etherType) { 0x8100: vlan; 0x0800: ipv4; default: accept; } }
    state vlan  { p.extract(h.vlan); transition select(h.vlan.etherType) { 0x0800: ipv4; default: accept; } }
    state ipv4  { p.extract(h.ipv4); transition select(h.ipv4.protocol) { 6: l4; 17: l4; default: accept; } }
    state l4    { p.extract(h.l4); transition accept; }
}

control pipe(inout headers_t h, out bool pass) {
    action drop()  { pass = false; }
    action allow() { pass = true; }
    table acl {
        key = { h.l4.dst : exact; }
        actions = { drop; allow; }
        default_action = allow();
        implementation = hash_table(256);
    }
    apply {
        pass = true;
        if (h.l4.isValid()) { acl.apply(); }
    }
}

ebpfFilter(prs(), pipe()) main;
