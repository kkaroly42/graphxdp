// SPDX-License-Identifier: GPL-2.0-only OR Apache-2.0
#include "nf_common.h"
SEC("freplace/ids")
int ids(struct xdp_md *ctx, struct pkt_metadata *meta)
{
    if (!meta) return XDP_PASS;
    struct l4view v; l4_parse(ctx, &v);
    if (v.ok && v.sport == 6666)
        meta->u.suspicious = 1;
    return XDP_PASS;
}
char _license[] SEC("license") = "GPL";
