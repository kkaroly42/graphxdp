// SPDX-License-Identifier: GPL-2.0-only OR Apache-2.0
#include "nf_common.h"
SEC("freplace/decap")
int decap(struct xdp_md *ctx, struct pkt_metadata *meta)
{
    if (!meta) return XDP_PASS;
    struct l4view v; l4_parse(ctx, &v);
    if (v.ok && v.dport == 4789) {
        meta->u.reinspect = 1;
        META_PARSE_INVALIDATE(meta);
    }
    return XDP_PASS;
}
char _license[] SEC("license") = "GPL";
