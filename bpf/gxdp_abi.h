// SPDX-License-Identifier: GPL-2.0-only OR Apache-2.0
#ifndef GXDP_ABI_H
#define GXDP_ABI_H

#ifdef GXDP_ABI_V2
#include "gxdp_meta.h"
#define META_FLOW_ID(m)        ((m)->u.flow_id)
#define META_RETURNED(m)       ((m)->std.pass)
#define META_CALL_NEXT(m)      do { } while (0)
#define META_PASS(m)           do { } while (0)
#define META_DROP(m)           do { (m)->std.verdict = GXDP_DROP; } while (0)
#define META_RETURN(m)         do { (m)->std.recirc_req = 1; } while (0)
#define META_EGRESS(m, act, port) do { (m)->std.egress_action = (act); (m)->std.egress_port = (port); } while (0)
#else
#include "stage_abi.h"
#define META_FLOW_ID(m)        ((m)->flow_id)
#define META_RETURNED(m)       ((m)->returned)
#define META_CALL_NEXT(m)      do { (m)->routing_decision = STAGE_CALL_NEXT; } while (0)
#define META_PASS(m)           do { (m)->routing_decision = STAGE_PASS; } while (0)
#define META_DROP(m)           do { (m)->routing_decision = STAGE_DROP; } while (0)
#define META_RETURN(m)         do { (m)->routing_decision = STAGE_RETURN; } while (0)
#define META_EGRESS(m, act, port) do { (m)->egress_action = (act); (m)->egress_port = (port); } while (0)
#endif

#endif
