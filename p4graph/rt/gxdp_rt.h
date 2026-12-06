// SPDX-License-Identifier: GPL-2.0-only OR Apache-2.0
#ifndef GXDP_RT_H
#define GXDP_RT_H

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#ifndef GXDP_NSLOTS
#error "define GXDP_NSLOTS before including gxdp_rt.h"
#endif
#ifndef MAX_CYCLES
#define MAX_CYCLES 1
#endif
#ifndef GXDP_APPLY_SITES
#define GXDP_APPLY_SITES GXDP_NSLOTS
#endif

#define MAX_VISITS (GXDP_APPLY_SITES * (MAX_CYCLES + 1) + 1)

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, struct pkt_metadata);
    __uint(max_entries, 1);
} pkt_meta_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, __u32);
    __uint(max_entries, 2);
} egress_cfg SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, __u64);
    __uint(max_entries, 5);
} io_stats SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, __u64);
    __uint(max_entries, 1);
} parse_stats SEC(".maps");

static __always_inline void io_inc(__u32 idx)
{
    __u64 *v = bpf_map_lookup_elem(&io_stats, &idx);
    if (v) (*v)++;
}

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, __u32);
    __uint(max_entries, GXDP_NSLOTS);
} stage_ctl SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, __u64);
    __uint(max_entries, GXDP_NSLOTS);
} stage_hits SEC(".maps");

#ifdef GAP_HISTO
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, __u64);
    __uint(max_entries, 64);
} gap_hist SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, __u64);
    __uint(max_entries, 2);
} gap_last SEC(".maps");
static __always_inline void gap_record(void)
{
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
    for (int i = 63; i >= 1; i--) { if (b == 0 && (gap >> i)) b = i; }
    __u64 *slot = bpf_map_lookup_elem(&gap_hist, &b);
    if (slot) (*slot)++;
    __u64 *mx = bpf_map_lookup_elem(&gap_last, &one);
    if (mx && gap > *mx) *mx = gap;
}
#else
static __always_inline void gap_record(void) {}
#endif

static __always_inline int egress_reflect(struct xdp_md *ctx)
{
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
}

static __always_inline int do_egress(struct xdp_md *ctx, struct pkt_metadata *meta)
{
    io_inc(2);
    switch (meta->std.egress_action) {
    case EGRESS_PASS:     return XDP_PASS;
    case EGRESS_DROP:     io_inc(1); return XDP_DROP;
    case EGRESS_TX:       return egress_reflect(ctx);
    case EGRESS_REDIRECT: return meta->std.egress_port
                                 ? bpf_redirect(meta->std.egress_port, 0) : XDP_PASS;
    default: break;
    }
    __u32 k = 0;
    __u32 *mode = bpf_map_lookup_elem(&egress_cfg, &k);
    if (!mode || *mode == 0) return XDP_PASS;
    if (*mode == 1) return egress_reflect(ctx);
    if (*mode == 3) { io_inc(1); return XDP_DROP; }
    k = 1;
    __u32 *ifx = bpf_map_lookup_elem(&egress_cfg, &k);
    if (ifx && *ifx) return bpf_redirect(*ifx, 0);
    return XDP_PASS;
}

#define GXDP_CALL_SLOT(slot, fn)                                                    \
    do {                                                                            \
        if (meta->std.visits < MAX_VISITS) {                                        \
            __u32 _k = (slot);                                                      \
            __u32 *_en = bpf_map_lookup_elem(&stage_ctl, &_k);                      \
            if (_en && *_en == 1) {                                                 \
                meta->std.visits++;                                                 \
                __u64 *_h = bpf_map_lookup_elem(&stage_hits, &_k);                  \
                if (_h) (*_h)++;                                                    \
                meta->std.verdict = GXDP_KEEP;                                      \
                int _rc = fn(ctx, meta);                                            \
                if (_rc == XDP_DROP || meta->std.verdict == GXDP_DROP) {            \
                    io_inc(1);                                                      \
                    return XDP_DROP;                                                \
                }                                                                   \
            }                                                                       \
        }                                                                           \
    } while (0)

#define GXDP_WEAK_SLOT(i)                                                           \
    __weak int stage_##i(struct xdp_md *ctx, struct pkt_metadata *meta)             \
    {                                                                               \
        if (!meta) return XDP_PASS;                                                 \
        GXDP_STUB_BODY                                                              \
    }
#ifdef STUB_DROP
#define GXDP_STUB_BODY meta->std.verdict = GXDP_DROP; return XDP_DROP;
#else
#define GXDP_STUB_BODY return XDP_PASS;
#endif

#endif
