// SPDX-License-Identifier: Apache-2.0
#ifndef _GRAPHXDP_P4_
#define _GRAPHXDP_P4_

#include <core.p4>
#include "gxdp_std_meta.p4"

extern Stage {
    Stage(bit<8> slot);
    void apply<M>(inout M meta);
}

parser  GxdpParser<H>(packet_in pkt, out H hdr);
control GxdpRoute<H, M>(inout H hdr, inout M meta, inout gxdp_std_t std);
package GraphXDP<H, M>(GxdpParser<H> p, GxdpRoute<H, M> r);

#endif
