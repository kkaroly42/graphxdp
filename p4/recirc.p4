// SPDX-License-Identifier: Apache-2.0
#include <core.p4>
#include <ebpf_model.p4>

header Ethernet_h {
    bit<48> dstAddr;
    bit<48> srcAddr;
    bit<16> etherType;
}

struct Headers_t {
    Ethernet_h ethernet;

    @graphxdp_recirculate
    bit<8> recirc;
}

parser prs(packet_in p, out Headers_t headers) {
    state start {
        p.extract(headers.ethernet);
        transition accept;
    }
}

control pipe(inout Headers_t headers, out bool pass) {
    apply {
        if (headers.ethernet.isValid() && headers.ethernet.etherType == 0x88B5)
            headers.recirc = 1;
        else
            headers.recirc = 0;
        pass = true;
    }
}

ebpfFilter(prs(), pipe()) main;
