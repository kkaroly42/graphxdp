#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
import sys

HEADER = '''// SPDX-License-Identifier: GPL-2.0-only OR Apache-2.0
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <bpf/bpf_helpers.h>
#include "stage_abi.h"
#include "gxdp_contract.h"

#ifndef MAX_CYCLES
#define MAX_CYCLES 1
#endif

#define MAX_VISITS ({N} * (MAX_CYCLES + 1) + 1)

struct {{
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, struct pkt_metadata);
    __uint(max_entries, 1);
}} pkt_meta_map SEC(".maps");

struct {{
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, __u32);
    __uint(max_entries, 2);
}} egress_cfg SEC(".maps");

#ifdef COUNT_INGRESS
struct {{
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, __u64);
    __uint(max_entries, 4);
}} io_stats SEC(".maps");

static __always_inline void io_inc(__u32 idx) {{
    __u64 *v = bpf_map_lookup_elem(&io_stats, &idx);
    if (v) (*v)++;
}}
#else
static __always_inline void io_inc(__u32 idx) {{ (void)idx; }}
#endif

#ifdef GAP_HISTO
struct {{
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, __u64);
    __uint(max_entries, 64);
}} gap_hist SEC(".maps");
struct {{
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, __u64);
    __uint(max_entries, 2);
}} gap_last SEC(".maps");

static __always_inline void gap_record(void) {{
    __u32 z = 0, one = 1;
    __u64 now = bpf_ktime_get_ns();
    __u64 *last = bpf_map_lookup_elem(&gap_last, &z);
    if (!last) return;
    __u64 prev = *last;
    *last = now;
    if (prev == 0) return;
    __u64 gap = now - prev;

    __u32 b = 0;
    #pragma unroll
    for (int i = 63; i >= 1; i--) {{
        if (b == 0 && (gap >> i)) b = i;
    }}
    __u64 *slot = bpf_map_lookup_elem(&gap_hist, &b);
    if (slot) (*slot)++;
    __u64 *mx = bpf_map_lookup_elem(&gap_last, &one);
    if (mx && gap > *mx) *mx = gap;
}}
#else
static __always_inline void gap_record(void) {{}}
#endif

#ifdef GXDP_NO_PARSE
static __always_inline int gx_shared_parse(struct xdp_md *ctx, struct pkt_metadata *meta)
{{
    meta->parse_id = 0;
    return 0;
}}
#else
static __always_inline
int gx_shared_parse(struct xdp_md *ctx, struct pkt_metadata *meta)
{{
    struct p4c_ctx c = {{ .data = (void *)(long)ctx->data,
                         .data_end = (void *)(long)ctx->data_end,
                         .len = (u32)((long)ctx->data_end - (long)ctx->data),
                         .recirculate = 0,
                         .meta = meta,
                         .xdp = ctx,
                         .ingress_ifindex = ctx->ingress_ifindex }};
    u32 len = 0;
    meta->parse_id = gxdp_parse(&c, (GXDP_HDR_T *)meta->hdr, &len) ? GXDP_HDR_ID : 0;
    meta->parse_len = len;
    io_inc(3);
    return 0;
}}
#endif

static __always_inline int egress_reflect(struct xdp_md *ctx)
{{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_PASS;
    __u8 tmp[ETH_ALEN];
    __builtin_memcpy(tmp, eth->h_source, ETH_ALEN);
    __builtin_memcpy(eth->h_source, eth->h_dest, ETH_ALEN);
    __builtin_memcpy(eth->h_dest, tmp, ETH_ALEN);
    return XDP_TX;
}}

static __always_inline int do_egress(struct xdp_md *ctx, struct pkt_metadata *meta)
{{
    io_inc(2);

    if (meta) {{
        switch (meta->egress_action) {{
        case EGRESS_PASS:     return XDP_PASS;
        case EGRESS_DROP:     io_inc(1); return XDP_DROP;
        case EGRESS_TX:       return egress_reflect(ctx);
        case EGRESS_REDIRECT: return meta->egress_port
                                     ? bpf_redirect(meta->egress_port, 0) : XDP_PASS;
        default: break;
        }}
    }}

    __u32 k = 0;
    __u32 *mode = bpf_map_lookup_elem(&egress_cfg, &k);
    if (!mode || *mode == 0)
        return XDP_PASS;

    if (*mode == 1)
        return egress_reflect(ctx);
    if (*mode == 3) {{
        io_inc(1); return XDP_DROP;
    }}

    k = 1;
    __u32 *ifx = bpf_map_lookup_elem(&egress_cfg, &k);
    if (ifx && *ifx)
        return bpf_redirect(*ifx, 0);
    return XDP_PASS;
}}

struct {{
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, __u32);
    __uint(max_entries, {N});
}} stage_ctl SEC(".maps");

struct {{
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, __u64);
    __uint(max_entries, {N});
}} stage_hits SEC(".maps");
'''

WEAK_SLOT = '''__weak int stage_{i}(struct xdp_md *ctx, struct pkt_metadata *meta)
{{
    if (!meta)
        return XDP_PASS;
#ifdef STUB_DROP
    meta->routing_decision = STAGE_DROP;
    return XDP_DROP;
#else
    meta->routing_decision = STAGE_CALL_NEXT;
    return XDP_PASS;
#endif
}}
'''

CALL_BLOCK = '''        if (meta->visits < MAX_VISITS) {{
            k = {i};
            en = bpf_map_lookup_elem(&stage_ctl, &k);
            if (en && *en == 1) {{
                meta->visits++;
                hit = bpf_map_lookup_elem(&stage_hits, &k);
                if (hit)
                    __sync_fetch_and_add(hit, 1);

                rc = stage_{i}(ctx, meta);
                if (rc == XDP_DROP || meta->routing_decision == STAGE_DROP) {{
                    io_inc(1);
                    return XDP_DROP;
                }}
                if (meta->routing_decision == STAGE_PASS)
                    return do_egress(ctx, meta);
                if (meta->routing_decision == STAGE_RETURN &&
                    meta->returned < MAX_CYCLES) {{
                    meta->returned++;
                    meta->routing_decision = STAGE_CALL_NEXT;
                    continue;
                }}

            }}
        }}
'''

FOOTER = '''
SEC("xdp")
int xdp_dispatcher(struct xdp_md *ctx)
{
    struct pkt_metadata *meta;
    __u32 zero = 0, k;
    __u32 *en;
    __u64 *hit;
    int rc;

    io_inc(0);
    gap_record();

    meta = bpf_map_lookup_elem(&pkt_meta_map, &zero);
    if (!meta)
        return XDP_PASS;

    meta->visits = 0;
    meta->routing_decision = STAGE_CALL_NEXT;
    meta->flow_id = 0;
    meta->returned = 0;
    meta->egress_action = EGRESS_DEFAULT;
    meta->egress_port = 0;
    gx_shared_parse(ctx, meta);

    #pragma unroll
    for (int cycle = 0; cycle < MAX_CYCLES + 1; cycle++) {
        if (cycle > 0 && meta->returned < cycle)
            break;
'''

CLOSE = '''    }

    return do_egress(ctx, meta);
}

char _license[] SEC("license") = "GPL";
'''


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: gen_dispatcher.py N")
    n = int(sys.argv[1])
    if n < 1:
        sys.exit("N must be >= 1")

    out = [HEADER.format(N=n)]
    for i in range(n):
        out.append(WEAK_SLOT.format(i=i))
    out.append(FOOTER)
    for i in range(n):
        out.append(CALL_BLOCK.format(i=i))
    out.append(CLOSE)
    sys.stdout.write("".join(out))


if __name__ == "__main__":
    main()
