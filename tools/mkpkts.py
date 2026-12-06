#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
import os, struct, sys

def csum(b):
    if len(b) % 2: b += b'\0'
    s = sum(struct.unpack('!%dH' % (len(b) // 2), b)); s = (s >> 16) + (s & 0xffff); s += s >> 16
    return (~s) & 0xffff

def pkt(dst='10.0.0.1', src='10.0.0.2', proto=17, sport=1234, dport=53):
    eth = bytes.fromhex('02000000000102000000000a') + struct.pack('!H', 0x0800)
    payload = b'\0' * 18
    l4 = (struct.pack('!HHHH', sport, dport, 8 + len(payload), 0) if proto == 17 else
          struct.pack('!HHIIBBHHH', sport, dport, 0, 0, 0x50, 0x02, 0xffff, 0, 0)) + payload
    ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(l4), 1, 0, 64, proto, 0,
                     bytes(int(x) for x in src.split('.')), bytes(int(x) for x in dst.split('.')))
    ip = ip[:10] + struct.pack('!H', csum(ip)) + ip[12:]
    return eth + ip + l4

out = sys.argv[1]; os.makedirs(out, exist_ok=True)
for name, kw in {
    't1_dns':  dict(dport=53),
    't1_web':  dict(dport=80),
    't1_bulk': dict(dport=7777, sport=1000),
    't1_tcp80': dict(proto=6, dport=80),
    't2_dns':  dict(dst='192.168.1.1', dport=53),
    'unknown': dict(dst='172.16.0.1', dport=53),
}.items():
    open(os.path.join(out, name + '.bin'), 'wb').write(pkt(**kw))
print('wrote 6 packets to', out)
