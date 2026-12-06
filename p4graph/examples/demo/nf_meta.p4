// SPDX-License-Identifier: Apache-2.0
struct nf_meta_t {
    bit<16> flow_id;
    bit<8>  class;
    bit<8>  suspicious;
    bit<8>  reinspect;
}
