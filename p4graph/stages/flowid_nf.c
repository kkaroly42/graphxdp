// SPDX-License-Identifier: GPL-2.0-only OR Apache-2.0
#include "nf_common.h"
SEC("freplace/flowid")
int flowid(struct xdp_md *ctx, struct pkt_metadata *meta)
{
    if (!meta) return XDP_PASS;
    struct l4view v; l4_parse(ctx, &v);
    if (v.ok) meta->u.flow_id = v.dport;
    return XDP_PASS;
}
char _license[] SEC("license") = "GPL";
