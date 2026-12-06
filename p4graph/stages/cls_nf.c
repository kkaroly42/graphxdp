// SPDX-License-Identifier: GPL-2.0-only OR Apache-2.0
#include "nf_common.h"
SEC("freplace/cls")
int cls(struct xdp_md *ctx, struct pkt_metadata *meta)
{
    if (!meta) return XDP_PASS;
    struct l4view v; l4_parse(ctx, &v);
    if (v.ok) {
        meta->u.flow_id = v.dport;
        meta->u.class = (v.dport == 53) ? 1 : (v.dport == 80) ? 2 : 3;
    }
    return XDP_PASS;
}
char _license[] SEC("license") = "GPL";
