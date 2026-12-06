#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
import json, os, re, subprocess, sys

USAGE = """usage:
  gxdp_ctl.py [--pindir DIR] [--json] table add|update|delete|get|default-set|default-get pipe P TABLE [action A] [key K ...] [data D ...] [priority N]
  gxdp_ctl.py [--pindir DIR] table init pipe P FILE.h
  gxdp_ctl.py [--pindir DIR] value-set insert|delete|get pipe P SET [value V ...]
  gxdp_ctl.py [--pindir DIR] counter get|set|reset pipe P COUNTER [key K] [value V]
  gxdp_ctl.py [--pindir DIR] stage enable|disable|hits SLOT
  gxdp_ctl.py [--pindir DIR] stf apply pipe P FILE.stf
  gxdp_ctl.py [--pindir DIR] --owners FILE [--tenant T] tenant stats [NAME]"""
PINDIR = "/sys/fs/bpf/xdp_pipeline"
DRY = False
JSON_OUT = False
QUIET = False
MAX_MASKS = 128
TENANT = None
OWNERS = None

def die(msg, code=1):
    sys.stderr.write("gxdp-ctl: %s\n" % msg); sys.exit(code)

def bt(*args, check=True, js=True):
    cmd = ["bpftool"] + (["-j"] if js else []) + list(args)
    if DRY and args[0] == "map" and args[1] in ("update", "delete"):
        print("DRY:", " ".join(cmd)); return None
    p = subprocess.run(cmd, capture_output=True, text=True)
    if p.returncode != 0:
        if check: die("bpftool %s failed: %s" % (" ".join(args[:3]), (p.stderr or p.stdout).strip()))
        return None
    return json.loads(p.stdout) if js and p.stdout.strip() else None

def hexs(b): return " ".join("%02x" % x for x in b)

def mref(ref):
    return ["id", str(ref[1])] if isinstance(ref, tuple) else ["pinned", ref]

def map_show(pin):
    j = bt("map", "show", *mref(pin), check=False)
    if j is None: die("no map at %s" % (pin,))
    return j

def map_lookup(pin, key):
    j = bt("map", "lookup", *mref(pin), "key", "hex", *hexs(key).split(), check=False)
    return j

def map_update(pin, key, value, flag=None):
    args = ["map", "update", *mref(pin), "key", "hex", *hexs(key).split(), "value", "hex", *hexs(value).split()]
    if flag: args.append(flag)
    bt(*args)

def map_update_ref(pin, key, inner_pin):
    bt("map", "update", *mref(pin), "key", "hex", *hexs(key).split(), "value", "pinned", inner_pin)

def map_delete(pin, key, check=True):
    bt("map", "delete", *mref(pin), "key", "hex", *hexs(key).split(), check=check)

def map_dump(pin):
    j = bt("map", "dump", *mref(pin), check=False)
    return j or []

def map_create(pin, mtype, ksz, vsz, entries, name, flags=0):
    args = ["map", "create", pin, "type", mtype, "key", str(ksz), "value", str(vsz), "entries", str(entries), "name", name[:15]]
    if flags: args += ["flags", str(flags)]
    bt(*args, js=False)

def _bytes(lst): return bytes(int(x, 16) for x in lst)

def entry_kv(e):
    k = _bytes(e["key"])
    if "values" in e: return k, [_bytes(v["value"]) for v in e["values"]]
    return k, _bytes(e["value"])

class BTF:
    def __init__(self, btf_id):
        self.types = {t["id"]: t for t in bt("btf", "dump", "id", str(btf_id))["types"]}
        self.byname = {}
        for t in self.types.values():
            if t.get("name") and t["name"] != "(anon)": self.byname.setdefault(t["name"], t)
    def strip(self, tid):
        t = self.types[tid]
        while t["kind"] in ("TYPEDEF", "CONST", "VOLATILE", "RESTRICT"): t = self.types[t["type_id"]]
        return t
    def size(self, tid):
        t = self.strip(tid)
        if t["kind"] == "ARRAY": return t["nr_elems"] * self.size(t["type_id"])
        if t["kind"] == "PTR": return 8
        return t["size"]
    def members(self, tid):
        t = self.strip(tid)
        if t["kind"] in ("STRUCT", "UNION"):
            return [(m["name"], m["bits_offset"] // 8, self.size(m["type_id"]), m["type_id"]) for m in t["members"]]
        return [("value", 0, self.size(tid), tid)]

def parse_int(tok):
    tok = tok.strip()
    if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", tok):
        a, b, c, d = (int(x) for x in tok.split(".")); return (a << 24) | (b << 16) | (c << 8) | d, "ipv4"
    if re.fullmatch(r"([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", tok):
        return int(tok.replace(":", ""), 16), "mac"
    return int(tok, 0), "int"

def swap_bytes(v, size): return int.from_bytes(v.to_bytes(size, "big"), "little")

def encode_struct(btf, tid, tokens, lpm_field=None):
    mem = btf.members(tid)
    out = bytearray(btf.size(tid))
    names = [m[0] for m in mem]
    has_plen = "prefixlen" in names
    data_mem = [m for m in mem if m[0] != "prefixlen"]
    if len(tokens) != len(data_mem):
        die("expected %d key field(s) (%s), got %d" % (len(data_mem), ",".join(m[0] for m in data_mem), len(tokens)))
    plen = None
    for (name, off, size, mtid), tok in zip(data_mem, tokens):
        if "/" in tok:
            if not has_plen: die("'/PLEN' given but table is not LPM")
            tok, p = tok.split("/", 1); plen = int(p); plen_off = off
            v, kind = parse_int(tok)
            if kind == "ipv4": v = swap_bytes(v, size)
        else:
            v, kind = parse_int(tok)
        out[off:off + size] = v.to_bytes(size, "little", signed=False)
    if has_plen:
        if plen is None: die("LPM table: one key field must carry /PLEN")
        pre = (plen_off - 4) * 8 + plen
        out[0:4] = pre.to_bytes(4, "little")
    return bytes(out)

def decode_struct(btf, tid, data):
    d = {}
    for name, off, size, mtid in btf.members(tid):
        t = btf.strip(mtid)
        if t["kind"] in ("STRUCT", "UNION"):
            d[name] = decode_struct(btf, mtid, data[off:off + size]) if size else {}
        elif size:
            d[name] = int.from_bytes(data[off:off + size], "little")
    return d

class Table:
    def __init__(self, pipe, name):
        self.dir = os.path.join(PINDIR, pipe); self.name = name
        self.main = os.path.join(self.dir, name)
        self.dflt = os.path.join(self.dir, name + "_defaultAction")
        self.keyless = False; self.ternary = False
        self.prefixes = os.path.join(self.dir, name + "_prefixes")
        self.tuples = os.path.join(self.dir, name + "_tuples_map")
        self.tmpl = os.path.join(self.dir, name + "_tuple")
        if not os.path.exists(self.main) and os.path.exists(self.prefixes):
            self._init_ternary(); return
        if not os.path.exists(self.main):
            if os.path.exists(self.dflt):
                self.keyless = True
            else:
                die("no table %s under %s" % (name, self.dir))
        info = map_show(self.dflt if self.keyless else self.main)
        self.type = "keyless" if self.keyless else info["type"]
        self.ksz = 0 if self.keyless else info["bytes_key"]; self.vsz = info["bytes_value"]
        if "btf_id" not in info: die("map %s carries no BTF" % (self.dflt if self.keyless else self.main))
        self.btf = BTF(info["btf_id"])
        self.ktid = None if self.keyless else self._tid(name + "_key", self.ksz)
        self.vtid = self._tid(name + "_value", self.vsz)
        self.is_lpm = self.type == "lpm_trie"
    def _tid(self, nm, fallback_size):
        if nm in self.btf.byname: return self.btf.byname[nm]["id"]
        for t in self.btf.types.values():
            if t["kind"] == "INT" and t["size"] == fallback_size and t.get("encoding") != "SIGNED": return t["id"]
        die("cannot resolve BTF type %s" % nm)
    def actions(self):
        mem = {m[0]: m for m in self.btf.members(self.vtid)}
        if "u" not in mem: return [("_NoAction", 0, 0, None)], mem
        u = self.btf.strip(mem["u"][3])
        return [(m["name"], i, self.btf.size(m["type_id"]), m["type_id"]) for i, m in enumerate(u["members"])], mem
    def encode_value(self, action, data, priority):
        acts, mem = self.actions()
        hit = [a for a in acts if a[0] == action or a[0].endswith("_" + action) or a[0].lstrip("_") == action]
        if len(hit) != 1: die("unknown action %r; have: %s" % (action, ", ".join(a[0] for a in acts)))
        name, aid, asz, atid = hit[0]
        out = bytearray(self.vsz)
        out[mem["action"][1]:mem["action"][1] + 4] = aid.to_bytes(4, "little")
        if "priority" in mem:
            out[mem["priority"][1]:mem["priority"][1] + 4] = int(priority or 0).to_bytes(4, "little")
        elif priority is not None: die("table has no priority field (not ternary)")
        if atid is not None and asz:
            params = self.btf.members(atid)
            if len(data) > len(params): die("action %s takes %d param(s) (%s), got %d" % (name, len(params), ",".join(p[0] for p in params), len(data)))
            uoff = mem["u"][1]
            for (pn, poff, psz, _), tok in zip(params, data):
                v, _k = parse_int(tok); out[uoff + poff:uoff + poff + psz] = v.to_bytes(psz, "little")
        elif data: die("action %s takes no parameters" % name)
        return bytes(out)
    def decode_value(self, b):
        acts, mem = self.actions()
        d = decode_struct(self.btf, self.vtid, b)
        aid = d.get("action", 0); an = acts[aid][0] if aid < len(acts) else "?%d" % aid
        r = {"action": an}
        if "priority" in d: r["priority"] = d["priority"]
        u = d.get("u", {}); r["params"] = u.get(an, {}) if isinstance(u, dict) else {}
        return r
    def decode_key(self, b):
        d = decode_struct(self.btf, self.ktid, b)
        if self.is_lpm and "prefixlen" in d:
            d["prefixlen_field_bits"] = d["prefixlen"]
        return d

    def _init_ternary(self):
        self.ternary = True
        for p in (self.tuples, self.tmpl): 
            if not os.path.exists(p): die("ternary table %s: missing %s" % (self.name, p))
        info = map_show(self.tmpl)
        self.type = "ternary"; self.inner_type = info["type"]; self.inner_flags = info.get("flags", 0)
        self.ksz = info["bytes_key"]; self.vsz = info["bytes_value"]; self.inner_max = info["max_entries"]
        if "btf_id" not in info: die("template map %s carries no BTF" % self.tmpl)
        self.btf = BTF(info["btf_id"])
        self.ktid = self._tid(self.name + "_key", self.ksz)
        self.vtid = self._tid(self.name + "_value", self.vsz)
        self.is_lpm = False
        pinfo = map_show(self.prefixes); self.pm_vsz = pinfo["bytes_value"]
        vm = {m[0]: m for m in self.btf.members(self.btf.byname[self.name + "_value_mask"]["id"])}
        self.o_tid, self.o_next, self.o_has = vm["tuple_id"][1], vm["next_tuple_mask"][1], vm["has_next"][1]
        self.max_masks = MAX_MASKS
    def _node(self, mask):
        e = map_lookup(self.prefixes, mask)
        if e is None: return None
        _, v = entry_kv(e)
        return {"tuple_id": int.from_bytes(v[self.o_tid:self.o_tid+4], "little"),
                "next": bytes(v[self.o_next:self.o_next+self.ksz]), "has_next": v[self.o_has]}
    def _node_bytes(self, tuple_id, nxt, has_next):
        v = bytearray(self.pm_vsz)
        v[self.o_tid:self.o_tid+4] = tuple_id.to_bytes(4, "little")
        v[self.o_next:self.o_next+self.ksz] = nxt; v[self.o_has] = 1 if has_next else 0
        return bytes(v)
    def _walk(self):
        head = self._node(bytes(self.ksz)); nodes = []
        if head is None: return None, nodes
        cur = head; seen = 0
        while cur["has_next"]:
            m = cur["next"]; n = self._node(m)
            if n is None: die("prefix list inconsistent: %s missing" % m.hex())
            nodes.append((m, n)); cur = n; seen += 1
            if seen > 4096: die("prefix list loop?")
        return head, nodes
    def _inner_ref(self, tuple_id):
        e = map_lookup(self.tuples, tuple_id.to_bytes(4, "little"))
        if e is None: die("tuples_map has no tuple %d" % tuple_id)
        _, v = entry_kv(e); return ("id", int.from_bytes(v, "little"))
    def encode_ternary_key(self, tokens):
        mem = self.btf.members(self.ktid)
        if len(tokens) != len(mem): die("expected %d key field(s) (%s), got %d" % (len(mem), ",".join(m[0] for m in mem), len(tokens)))
        key = bytearray(self.ksz); mask = bytearray(self.ksz)
        for (name, off, size, _), tok in zip(mem, tokens):
            full = (1 << (8*size)) - 1
            if "^" in tok: v, m = tok.split("^", 1); v, _ = parse_int(v); m = int(m, 0)
            elif "/" in tok: v, pl = tok.split("/", 1); v, _ = parse_int(v); pl = int(pl); m = full ^ ((1 << (8*size - pl)) - 1)
            else: v, _ = parse_int(tok); m = full
            key[off:off+size] = (v & m).to_bytes(size, "little"); mask[off:off+size] = m.to_bytes(size, "little")
        if not any(mask): die("all-zero mask: use default-set instead")
        return bytes(key), bytes(mask)
    def decode_mask(self, mask):
        return {name: int.from_bytes(mask[off:off+size], "little") for name, off, size, _ in self.btf.members(self.ktid)}
    def ternary_put(self, tokens, action, data, priority, update):
        key, mask = self.encode_ternary_key(tokens)
        val = self.encode_value(action, data, priority)
        node = self._node(mask)
        if node is None:
            if update: die("update: no entries with this mask (update must not create prefixes)")
            head, nodes = self._walk()
            if len(nodes) >= self.max_masks:
                die("refusing mask #%d: the datapath walks at most %d masks (MAX_%s_KEY_MASKS); entries beyond it would never match"
                    % (len(nodes) + 1, self.max_masks, self.name.upper()))
            tid = max([n["tuple_id"] for _, n in nodes], default=0) + 1
            pin = os.path.join(self.dir, "%s_tuple_%d" % (self.name, tid))
            map_create(pin, self.inner_type, self.ksz, self.vsz, self.inner_max, "tup%d" % tid, self.inner_flags)
            map_update_ref(self.tuples, tid.to_bytes(4, "little"), pin)
            map_update(self.prefixes, mask, self._node_bytes(tid, bytes(self.ksz), 0), "noexist")
            if head is None:
                map_update(self.prefixes, bytes(self.ksz), self._node_bytes(0, mask, 1), "noexist")
            else:
                tmask, tnode = (nodes[-1] if nodes else (bytes(self.ksz), head))
                map_update(self.prefixes, tmask, self._node_bytes(tnode["tuple_id"], mask, 1), "exist")
            node = {"tuple_id": tid}
        inner = self._inner_ref(node["tuple_id"])
        map_update(inner, key, val, "exist" if update else "noexist")
        return {"key": decode_struct(self.btf, self.ktid, key), "mask": self.decode_mask(mask),
                "tuple_id": node["tuple_id"], "value": self.decode_value(val)}
    def ternary_delete(self, tokens):
        key, mask = self.encode_ternary_key(tokens)
        node = self._node(mask)
        if node is None: die("no entries with this mask", 2)
        inner = self._inner_ref(node["tuple_id"])
        if map_lookup(inner, key) is None: die("no such entry", 2)
        map_delete(inner, key)
        if map_dump(inner): return {"ok": "delete", "tuple_id": node["tuple_id"], "tuple_now_empty": False}
        head, nodes = self._walk()
        prev_mask, prev = bytes(self.ksz), head
        for m, n in nodes:
            if m == mask: break
            prev_mask, prev = m, n
        map_update(self.prefixes, prev_mask, self._node_bytes(prev["tuple_id"], node["next"], node["has_next"]), "exist")
        map_delete(self.prefixes, mask)
        map_delete(self.tuples, node["tuple_id"].to_bytes(4, "little"), check=False)
        pin = os.path.join(self.dir, "%s_tuple_%d" % (self.name, node["tuple_id"]))
        if os.path.exists(pin): os.unlink(pin)
        return {"ok": "delete", "tuple_id": node["tuple_id"], "tuple_now_empty": True, "prefix_unlinked": True}
    def ternary_get(self, tokens=None):
        head, nodes = self._walk()
        rows = []; masks = []
        for m, n in nodes:
            masks.append({"mask": self.decode_mask(m), "tuple_id": n["tuple_id"]})
            if tokens is not None:
                k, mk = self.encode_ternary_key(tokens)
                if mk != m: continue
                e = map_lookup(self._inner_ref(n["tuple_id"]), k)
                if e is not None:
                    kk, v = entry_kv(e); rows.append({"key": decode_struct(self.btf, self.ktid, kk), "mask": self.decode_mask(m), "tuple_id": n["tuple_id"], "value": self.decode_value(v)})
                continue
            for e in map_dump(self._inner_ref(n["tuple_id"])):
                kk, v = entry_kv(e)
                rows.append({"key": decode_struct(self.btf, self.ktid, kk), "mask": self.decode_mask(m), "tuple_id": n["tuple_id"], "value": self.decode_value(v)})
        return {"table": self.name, "type": "ternary", "masks": len(nodes), "max_masks": self.max_masks, "mask_list": masks, "entries": rows}

def out(obj):
    if QUIET: return
    print(json.dumps(obj, indent=None) if JSON_OUT else json.dumps(obj, indent=2))

def cmd_table(op, pipe, name, kw):
    t = Table(pipe, name)
    if t.keyless and op in ("add", "update", "delete", "get"): die("%s has no key; only default-set/default-get apply" % name)
    if op in ("add", "update", "delete") and "key" not in kw: die("%s needs key" % op)
    if t.ternary and op in ("add", "update", "delete", "get"):
        if op in ("add", "update"):
            if "action" not in kw: die("%s needs action" % op)
            r = t.ternary_put(kw["key"], kw["action"][0], kw.get("data", []), kw.get("priority", [0])[0], op == "update"); r["ok"] = op; out(r)
        elif op == "delete": out(t.ternary_delete(kw["key"]))
        else: out(t.ternary_get(kw.get("key")))
        return
    if op in ("add", "update"):
        if "action" not in kw: die("%s needs action" % op)
        key = encode_struct(t.btf, t.ktid, kw["key"])
        val = t.encode_value(kw["action"][0], kw.get("data", []), kw.get("priority", [None])[0])
        map_update(t.main, key, val, "noexist" if op == "add" else "exist")
        out({"ok": op, "table": name, "key": t.decode_key(key), "value": t.decode_value(val)})
    elif op == "delete":
        map_delete(t.main, encode_struct(t.btf, t.ktid, kw["key"])); out({"ok": "delete", "table": name})
    elif op == "get":
        if "key" in kw:
            e = map_lookup(t.main, encode_struct(t.btf, t.ktid, kw["key"]))
            if e is None: die("no such entry", 2)
            k, v = entry_kv(e); out({"key": t.decode_key(k), "value": t.decode_value(v)})
        else:
            rows = []
            for e in map_dump(t.main):
                k, v = entry_kv(e); rows.append({"key": t.decode_key(k), "value": t.decode_value(v)})
            out({"table": name, "type": t.type, "entries": rows})
    elif op == "default-set":
        if "action" not in kw: die("default-set needs action")
        val = t.encode_value(kw["action"][0], kw.get("data", []), None)
        map_update(t.dflt, (0).to_bytes(4, "little"), val, None); out({"ok": "default-set", "table": name, "value": t.decode_value(val)})
    elif op == "default-get":
        e = map_lookup(t.dflt, (0).to_bytes(4, "little")); k, v = entry_kv(e); out({"table": name, "default": t.decode_value(v)})
    else: die("unknown table op %s" % op)

def cmd_value_set(op, pipe, name, kw):
    d = os.path.join(PINDIR, pipe); pin = os.path.join(d, name)
    if not os.path.exists(pin) and os.path.exists(os.path.join(d, "prs_" + name)): pin = os.path.join(d, "prs_" + name); name = "prs_" + name
    info = map_show(pin); btf = BTF(info["btf_id"])
    ktid = btf.byname[name + "_key"]["id"] if name + "_key" in btf.byname else None
    def enc(tokens):
        if ktid is None:
            v, _ = parse_int(tokens[0]); return v.to_bytes(info["bytes_key"], "little")
        return encode_struct(btf, ktid, tokens)
    if op == "insert":
        map_update(pin, enc(kw["value"]), (1).to_bytes(info["bytes_value"], "little"), "noexist"); out({"ok": "insert", "set": name})
    elif op == "delete":
        map_delete(pin, enc(kw["value"])); out({"ok": "delete", "set": name})
    elif op == "get":
        rows = [decode_struct(btf, ktid, entry_kv(e)[0]) if ktid else int.from_bytes(entry_kv(e)[0], "little") for e in map_dump(pin)]
        out({"set": name, "members": rows})
    else: die("unknown value-set op %s" % op)

def cmd_counter(op, pipe, name, kw):
    pin = os.path.join(PINDIR, pipe, name); info = map_show(pin)
    percpu = info["type"].startswith("percpu")
    ksz, vsz = info["bytes_key"], info["bytes_value"]
    ncpu = os.cpu_count()
    def key(): v, _ = parse_int(kw["key"][0]); return v.to_bytes(ksz, "little")
    if op == "get":
        if "key" in kw:
            e = map_lookup(pin, key());
            if e is None: die("no such counter entry", 2)
            k, v = entry_kv(e)
            val = sum(int.from_bytes(x, "little") for x in v) if percpu else int.from_bytes(v, "little")
            out({"counter": name, "key": int.from_bytes(k, "little"), "value": val, "percpu": percpu})
        else:
            rows = []
            for e in map_dump(pin):
                k, v = entry_kv(e)
                rows.append({"key": int.from_bytes(k, "little"), "value": sum(int.from_bytes(x, "little") for x in v) if percpu else int.from_bytes(v, "little")})
            out({"counter": name, "percpu": percpu, "entries": rows})
    elif op in ("set", "reset"):
        v = int(kw["value"][0], 0) if op == "set" else 0
        one = v.to_bytes(vsz, "little")
        val = (one + bytes(vsz) * (ncpu - 1)) if percpu else one
        map_update(pin, key(), val, None); out({"ok": op, "counter": name, "value": v})
    else: die("unknown counter op %s" % op)

def tenant_check_pipe(pipe):
    if TENANT and not (pipe == TENANT or pipe.startswith(TENANT + "/")):
        die("tenant %s may not address pipe %r (only %s/<instance>)" % (TENANT, pipe, TENANT))

def tenant_check_slot(slot):
    if not TENANT: return
    if not OWNERS: die("--tenant needs --owners <graph>.owners.json (written by gen_graph.py)")
    own = json.load(open(OWNERS))["slot_owner"].get(str(int(slot)))
    if own != TENANT: die("tenant %s may not operate slot %s (owned by %s)" % (TENANT, slot, own or "nobody"))

def cmd_tenant(op, name=None):
    if op != "stats": die("unknown tenant op %s" % op)
    if not OWNERS: die("tenant stats needs --owners <graph>.owners.json")
    tn = json.load(open(OWNERS))["tenants"]; pin = os.path.join(PINDIR, "tenant_stats")
    want = [name] if name else ([TENANT] if TENANT else list(tn))
    rows = {}
    for t in want:
        if t not in tn: die("unknown tenant %s" % t)
        e = map_lookup(pin, tn[t]["ordinal"].to_bytes(4, "little"))
        _, v = entry_kv(e) if e else (None, [])
        rows[t] = sum(int.from_bytes(x, "little") for x in v) if isinstance(v, list) else int.from_bytes(v, "little")
    out({"tenant_stats": rows})

def cmd_stage(op, slot):
    tenant_check_slot(slot)
    ctl = os.path.join(PINDIR, "stage_ctl"); hits = os.path.join(PINDIR, "stage_hits")
    k = int(slot).to_bytes(4, "little")
    if op in ("enable", "disable"):
        map_update(ctl, k, (1 if op == "enable" else 0).to_bytes(4, "little")); out({"ok": op, "slot": int(slot)})
    elif op == "hits":
        e = map_lookup(hits, k); _, v = entry_kv(e)
        out({"slot": int(slot), "hits": sum(int.from_bytes(x, "little") for x in v) if isinstance(v, list) else int.from_bytes(v, "little")})
    else: die("unknown stage op %s" % op)

def cmd_stf(pipe, path):
    global QUIET
    n = 0; QUIET = True
    for line in open(path):
        tok = line.split()
        if not tok or tok[0] not in ("add", "setdefault"): continue
        m = re.match(r"([A-Za-z0-9_.]+)\((.*)\)$", " ".join(tok[3:] if tok[0] == "add" else tok[2:]).strip())
        action_str = None
        keys, rest = [], []
        for t in (tok[3:] if tok[0] == "add" else tok[2:]):
            if t.startswith("key.field") and ":" in t: keys.append(t.split(":", 1)[1])
            else: rest.append(t)
        m = re.match(r"([A-Za-z0-9_.]+)\((.*)\)$", " ".join(rest).strip())
        if not m: die("cannot parse action in STF line: %s" % line.strip())
        action = m.group(1).replace(".", "_"); args = [a.split(":", 1)[1].strip() if ":" in a else a.strip() for a in m.group(2).split(",") if a.strip()]
        table = tok[1].replace(".", "_")
        if tok[0] == "setdefault":
            cmd_table("default-set", pipe, table, {"action": [action], "data": args})
        else:
            kw = {"key": keys, "action": [action], "data": args}
            prio = tok[2]
            if prio and prio != "0": kw["priority"] = [prio]
            try: cmd_table("add", pipe, table, kw)
            except SystemExit as e:
                if "priority" in str(e): cmd_table("add", pipe, table, {"key": keys, "action": [action], "data": args})
                else: raise
        n += 1
    QUIET = False
    out({"ok": "stf", "applied": n})

def cmd_init(pipe, header):
    src = open(header).read()
    m = re.search(r"static void init_tables\(\)\s*\{(.*?)\n\}", src, re.S)
    if not m: die("no init_tables() in %s" % header)
    body = m.group(1); n = 0; done = []
    for blk in re.finditer(r"BPF_OBJ_GET\(MAP_PATH \"/(\w+)\"\).*?\.action = (\w+),\s*\.u = \{\.(\w+) = \{([^}]*)\}\}", body, re.S):
        mapname, act_macro, member, args = blk.groups()
        if not mapname.endswith("_defaultAction"): continue
        table = mapname[: -len("_defaultAction")]
        data = [a.strip() for a in args.split(",") if a.strip()]
        action = "_NoAction" if act_macro == "0" else member
        global QUIET; q = QUIET; QUIET = True
        try: cmd_table("default-set", pipe, table, {"action": [action], "data": data})
        finally: QUIET = q
        done.append({"table": table, "default": action, "params": data}); n += 1
    out({"ok": "init", "pipe": pipe, "defaults_installed": n, "tables": done})

def parse_kw(tokens):
    kw, cur = {}, None
    for t in tokens:
        if t in ("key", "action", "data", "priority", "value", "pipe"):
            cur = t; kw.setdefault(cur, []); continue
        if cur is None: die("unexpected token %r" % t)
        kw[cur].append(t)
    return kw

def main(argv):
    global PINDIR, DRY, JSON_OUT, MAX_MASKS, TENANT, OWNERS
    a = []
    it = iter(argv)
    for t in it:
        if t == "--pindir": PINDIR = next(it)
        elif t == "--dry-run": DRY = True
        elif t == "--json": JSON_OUT = True
        elif t == "--max-masks": MAX_MASKS = int(next(it))
        elif t == "--tenant": TENANT = next(it)
        elif t == "--owners": OWNERS = next(it)
        else: a.append(t)
    if len(a) < 2: print(USAGE); sys.exit(1)
    obj, op = a[0], a[1]
    if obj == "stage": return cmd_stage(op, a[2])
    if obj == "tenant": return cmd_tenant(op, a[2] if len(a) > 2 else None)
    if obj == "stf":
        kw = parse_kw(a[2:-1]); return cmd_stf(kw["pipe"][0], a[-1])
    if obj == "table" and op == "init":
        kw = parse_kw(a[2:-1]); return cmd_init(kw["pipe"][0], a[-1])
    if a[2] != "pipe": die("expected: %s %s pipe P NAME ..." % (obj, op))
    pipe, name = a[3], a[4]; kw = parse_kw(a[5:]); tenant_check_pipe(pipe)
    if obj == "table": cmd_table(op, pipe, name, kw)
    elif obj == "value-set": cmd_value_set(op, pipe, name, kw)
    elif obj == "counter": cmd_counter(op, pipe, name, kw)
    else: die("unknown object %s" % obj)

if __name__ == "__main__":
    main(sys.argv[1:])
