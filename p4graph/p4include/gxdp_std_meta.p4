// SPDX-License-Identifier: Apache-2.0
#ifndef _GXDP_STD_META_P4_
#define _GXDP_STD_META_P4_

const bit<8> GXDP_KEEP = 0;
const bit<8> GXDP_DROP = 1;

const bit<8> EGRESS_DEFAULT  = 0;
const bit<8> EGRESS_PASS     = 1;
const bit<8> EGRESS_TX       = 2;
const bit<8> EGRESS_REDIRECT = 3;
const bit<8> EGRESS_DROP     = 4;

struct gxdp_std_t {

    bit<8>  verdict;
    bit<8>  recirc_req;
    bit<8>  egress_action;
    bit<8>  pass;
    bit<32> egress_port;

    bit<8>  tenant;
    bit<8>  next;
    bit<8>  recirc;
    bit<8>  drop;

    bit<32> visits;
}

#endif
