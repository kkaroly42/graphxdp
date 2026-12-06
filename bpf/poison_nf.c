// SPDX-License-Identifier: GPL-2.0-only OR Apache-2.0
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include "stage_abi.h"
#include "gxdp_contract.h"

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, __u32);
    __uint(max_entries, 2);
} poison_cfg SEC(".maps");

SEC("freplace/synth")
int synth(struct xdp_md *ctx, struct pkt_metadata *meta)
{
    if (!meta)
        return XDP_PASS;
    __u32 k = 0, k1 = 1;
    __u32 *mode = bpf_map_lookup_elem(&poison_cfg, &k);
    __u32 *port = bpf_map_lookup_elem(&poison_cfg, &k1);
    if (mode && port && *mode && meta->parse_id == GXDP_HDR_ID) {
        GXDP_HDR_T *h = (GXDP_HDR_T *)meta->hdr;
        h->l4.dst = (__u16)*port;
        if (*mode == 2)
            META_PARSE_INVALIDATE(meta);
    }
    meta->routing_decision = STAGE_CALL_NEXT;
    return XDP_PASS;
}
char _license[] SEC("license") = "GPL";
