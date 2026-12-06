// SPDX-License-Identifier: GPL-2.0-only OR Apache-2.0
#include "nf_common.h"
SEC("freplace/dropnf")
int dropnf(struct xdp_md *ctx, struct pkt_metadata *meta)
{
    if (!meta) return XDP_PASS;
    meta->std.verdict = GXDP_DROP;
    return XDP_DROP;
}
char _license[] SEC("license") = "GPL";
