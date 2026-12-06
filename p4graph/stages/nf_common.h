// SPDX-License-Identifier: GPL-2.0-only OR Apache-2.0
#ifndef GXDP_NF_COMMON_H
#define GXDP_NF_COMMON_H
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/udp.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include "gxdp_meta.h"
#if __has_include("gxdp_contract.h")
#include "gxdp_contract.h"
#endif

struct l4view { __u8 ok; __u8 proto; __u32 saddr, daddr; __u16 sport, dport; };

static __always_inline void l4_view(struct xdp_md *ctx, struct pkt_metadata *meta, struct l4view *v)
{
    __builtin_memset(v, 0, sizeof(*v));
#ifdef GXDP_HDR_ID
    if (meta->parse_id == GXDP_HDR_ID) {
        const GXDP_HDR_T *h = (const GXDP_HDR_T *)meta->hdr;
        if (!h->ipv4.ebpf_valid) return;
        v->proto = h->ipv4.protocol; v->saddr = h->ipv4.src; v->daddr = h->ipv4.dst;
        if (!h->l4.ebpf_valid) return;
        v->sport = h->l4.src; v->dport = h->l4.dst; v->ok = 1;
        return;
    }
#endif
#ifndef GXDP_NO_OWN_PARSE
    void *data = (void *)(long)ctx->data, *end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > end || eth->h_proto != bpf_htons(ETH_P_IP)) return;
    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > end) return;
    v->proto = ip->protocol; v->saddr = bpf_ntohl(ip->saddr); v->daddr = bpf_ntohl(ip->daddr);
    if (ip->protocol != IPPROTO_UDP && ip->protocol != IPPROTO_TCP) return;
    struct udphdr *uh = (void *)ip + ip->ihl * 4;
    if ((void *)(uh + 1) > end) return;
    v->sport = bpf_ntohs(uh->source); v->dport = bpf_ntohs(uh->dest); v->ok = 1;
#endif
}

#define l4_parse(ctx, v) l4_view((ctx), meta, (v))
#endif
