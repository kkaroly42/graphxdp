// SPDX-License-Identifier: GPL-2.0-only OR Apache-2.0
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include "gxdp_abi.h"

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, __u32);
    __uint(max_entries, 1);
} cycle_cfg SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, __u32);
    __uint(max_entries, 1);
} cycle_stats SEC(".maps");

SEC("freplace/synth")
int synth(struct xdp_md *ctx, struct pkt_metadata *meta)
{
    if (!meta)
        return XDP_PASS;

    __u32 k = 0;
    __u32 *tgt = bpf_map_lookup_elem(&cycle_cfg, &k);
    __u32 target = tgt ? *tgt : 0;

    __u32 *mx = bpf_map_lookup_elem(&cycle_stats, &k);
    if (mx && META_RETURNED(meta) > *mx)
        *mx = META_RETURNED(meta);

    if (META_RETURNED(meta) < target) {
        META_RETURN(meta);
        return XDP_PASS;
    }
    META_CALL_NEXT(meta);
    return XDP_PASS;
}
char _license[] SEC("license") = "GPL";
