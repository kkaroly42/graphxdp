// SPDX-License-Identifier: Apache-2.0
// Parts of this file are taken from backends/ebpf/runtime/ebpf_kernel.h of p4c (Copyright 2018 VMware, Inc., Apache-2.0).
#ifndef P4C_XDP_SHIM_H
#define P4C_XDP_SHIM_H

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include "stage_abi.h"

#ifndef bool
#define bool _Bool
#define true 1
#define false 0
#endif

typedef __u8  u8;
typedef __u16 u16;
typedef __u32 u32;
typedef __u64 u64;

#ifndef _SIZE_T_DEFINED
typedef __SIZE_TYPE__ size_t;
#define _SIZE_T_DEFINED
#endif

static __always_inline u64 gxdp_load_tail(const u8 *p, const void *end, int n)
{
    u64 v = 0;
    for (int i = 0; i < n; i++) {
        v <<= 8;
        if ((const void *)(p + i + 1) <= end)
            v |= p[i];
    }
    return v;
}
#define GXDP_LOAD(data, b, n, fast)                                                \
    ((const void *)((u8 *)(data) + (b) + (n)) <= (const void *)ebpf_packetEnd      \
         ? (fast) : (__typeof__(fast))gxdp_load_tail((u8 *)(data) + (b), ebpf_packetEnd, (n)))
#define load_byte(data, b)  (*(((u8*)(data)) + (b)))
#define load_half(data, b)  GXDP_LOAD(data, b, 2, bpf_ntohs(*(u16 *)((u8*)(data) + (b))))
#define load_word(data, b)  GXDP_LOAD(data, b, 4, bpf_ntohl(*(u32 *)((u8*)(data) + (b))))
#define load_dword(data, b) GXDP_LOAD(data, b, 8, bpf_be64_to_cpu(*(u64 *)((u8*)(data) + (b))))

#ifndef htons
#define htons(x)  bpf_htons(x)
#define htonl(x)  bpf_htonl(x)
#define htonll(x) bpf_cpu_to_be64(x)
#define ntohs(x)  bpf_ntohs(x)
#define ntohl(x)  bpf_ntohl(x)
#define ntohll(x) bpf_be64_to_cpu(x)
#endif

#define REGISTER_START()
#define REGISTER_END()
#define REGISTER_TABLE(NAME, TYPE, KEY_TYPE, VALUE_TYPE, MAX_ENTRIES) \
struct {                                                             \
    __uint(type, TYPE);                                              \
    __type(key, KEY_TYPE);                                           \
    __type(value, VALUE_TYPE);                                       \
    __uint(max_entries, MAX_ENTRIES);                                \
} NAME SEC(".maps");

#define REGISTER_TABLE_FLAGS(NAME, TYPE, KEY_TYPE, VALUE_TYPE, MAX_ENTRIES, FLAGS) \
struct {                                                             \
    __uint(type, TYPE);                                              \
    __type(key, KEY_TYPE);                                           \
    __type(value, VALUE_TYPE);                                       \
    __uint(max_entries, MAX_ENTRIES);                                \
    __uint(map_flags, FLAGS);                                        \
} NAME SEC(".maps");

#define REGISTER_TABLE_INNER(NAME, TYPE, KEY_TYPE, VALUE_TYPE, MAX_ENTRIES, ID, INNER_IDX) \
struct NAME {                                                        \
    __uint(type, TYPE);                                              \
    __type(key, KEY_TYPE);                                           \
    __type(value, VALUE_TYPE);                                       \
    __uint(max_entries, MAX_ENTRIES);                                \
} NAME SEC(".maps");
#define REGISTER_TABLE_OUTER(NAME, TYPE, KEY_TYPE, VALUE_TYPE, MAX_ENTRIES, INNER_ID, INNER_NAME) \
struct {                                                             \
    __uint(type, TYPE);                                              \
    __type(key, KEY_TYPE);                                           \
    __type(value, VALUE_TYPE);                                       \
    __uint(max_entries, MAX_ENTRIES);                                \
    __array(values, struct INNER_NAME);                             \
} NAME SEC(".maps");
#define REGISTER_TABLE_NO_KEY_TYPE(NAME, TYPE, KEY_SIZE, VALUE_TYPE, MAX_ENTRIES) \
struct {                                                             \
    __uint(type, TYPE);                                              \
    __uint(key_size, KEY_SIZE);                                      \
    __type(value, VALUE_TYPE);                                       \
    __uint(max_entries, MAX_ENTRIES);                                \
} NAME SEC(".maps");
#define BPF_ANNOTATE_KV_PAIR(NAME, KEY_TYPE, VALUE_TYPE)
#define BPF_MAP_LOOKUP_ELEM(table, key)         bpf_map_lookup_elem(&table, key)
#define BPF_MAP_UPDATE_ELEM(table, key, val, f) bpf_map_update_elem(&table, key, val, f)
#define BPF_MAP_DELETE_ELEM(table, key)         bpf_map_delete_elem(&table, key)

#ifndef TC_ACT_OK
#define TC_ACT_OK   0
#define TC_ACT_SHOT 2
#endif

struct p4c_ctx { void *data; void *data_end; u32 len; u8 recirculate; struct pkt_metadata *meta;
                 struct xdp_md *xdp; u32 ingress_ifindex; u32 out_port; };
#define SK_BUFF struct p4c_ctx

static __always_inline int gxdp_adjust_head(struct p4c_ctx *c, int delta)
{
    int rc = bpf_xdp_adjust_head(c->xdp, delta);
    c->data = (void *)(long)c->xdp->data;
    c->data_end = (void *)(long)c->xdp->data_end;
    c->len = (u32)((long)c->xdp->data_end - (long)c->xdp->data);
    return rc;
}

#endif
