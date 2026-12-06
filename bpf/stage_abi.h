// SPDX-License-Identifier: GPL-2.0-only OR Apache-2.0
#ifndef GRAPHXDP_STAGE_ABI_H
#define GRAPHXDP_STAGE_ABI_H

#define STAGE_PASS       0
#define STAGE_DROP       1
#define STAGE_CALL_NEXT  2
#define STAGE_RETURN     3

#define EGRESS_DEFAULT   0
#define EGRESS_PASS      1
#define EGRESS_TX        2
#define EGRESS_REDIRECT  3
#define EGRESS_DROP      4

#ifndef MAX_STAGES
#define MAX_STAGES 8
#endif

#ifndef GXDP_HDR_MAX
#define GXDP_HDR_MAX 256
#endif

struct pkt_metadata {
    __u32 visits;
    __u32 routing_decision;
    __u32 flow_id;
    __u32 returned;
    __u32 egress_action;
    __u32 egress_port;

    __u32 parse_id;
    __u32 parse_len;

    __u8  hdr[GXDP_HDR_MAX];
};

#define GXDP_SHARED_PARSE(skb, id) ((skb)->meta->parse_id == (id))
#define META_PARSE_INVALIDATE(m)   do { (m)->parse_id = 0; } while (0)
#define GXDP_PARSE_STALE(skb)      META_PARSE_INVALIDATE((skb)->meta)

#endif
