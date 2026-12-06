#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
import socket, sys
iface, path = sys.argv[1], sys.argv[2]
count = int(sys.argv[3]) if len(sys.argv) > 3 else 1
frame = open(path, 'rb').read()
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
s.bind((iface, 0))
for _ in range(count):
    s.send(frame)
print('sent %d frames of %d bytes on %s' % (count, len(frame), iface))
