#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
import argparse, json, os, re, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gxdp_meta

BINOPS = {'Equ': '==', 'Neq': '!=', 'Lss': '<', 'Leq': '<=', 'Grt': '>', 'Geq': '>=',
          'LAnd': '&&', 'LOr': '||', 'BAnd': '&', 'BOr': '|', 'BXor': '^',
          'Add': '+', 'Sub': '-', 'Mul': '*', 'Div': '/', 'Mod': '%', 'Shl': '<<', 'Shr': '>>'}
ARITH = {'Add', 'Sub', 'Mul', 'Shl', 'Cmpl', 'Neg', 'Concat'}


def die(msg):
    sys.exit("gxdp_dispc: error: " + msg)


def ctype(w):
    return '__u8' if w <= 8 else '__u16' if w <= 16 else '__u32' if w <= 32 else '__u64'


def mask(w):
    return '0x%xULL' % ((1 << w) - 1)


def cconst(v):
    v = int(v)
    if v < 0:
        return '(%d)' % v
    return '%dULL' % v if v > 0xFFFFFFFF else '%dU' % v


class IR:
    def __init__(self, path):
        self.root = json.load(open(path))
        self.ids = {}
        self._index(self.root)

    def _index(self, n):
        if isinstance(n, dict):
            if 'Node_ID' in n and 'Node_Type' in n:
                self.ids[n['Node_ID']] = n
            for v in n.values():
                self._index(v)
        elif isinstance(n, list):
            for v in n:
                self._index(v)

    def r(self, n):
        if isinstance(n, dict) and 'Node_Type' not in n and 'Node_ID' in n:
            return self.ids[n['Node_ID']]
        return n

    def vec(self, n):
        n = self.r(n)
        if n is None:
            return []
        return [self.r(x) for x in n.get('vec', [])]

    def nt(self, n):
        n = self.r(n)
        return n.get('Node_Type') if isinstance(n, dict) else None

    def objects(self):
        return self.vec(self.root['objects'])

    def ann(self, node, name):
        node = self.r(node)
        for a in self.vec(node.get('annotations')):
            if a.get('name') == name:
                body = self.r(a.get('body'))
                if isinstance(body, dict) and 'value' in body:
                    return self.vec(body['value'])
                return self.vec(a.get('expr'))
        return None

    def ann_str(self, node, name):
        ex = self.ann(node, name)
        if not ex:
            return None
        e = self.r(ex[0])
        if e.get('Node_Type') == 'StringLiteral':
            return e.get('value')
        if e.get('Node_Type') == 'AnnotationToken':
            return str(e.get('text', '')).strip('"')
        return None

    def ext_name(self, node):
        s = self.ann_str(node, 'name')
        if s:
            return s.lstrip('.').split('.')[-1]
        return self.r(node)['name']


class Compiler:
    def __init__(self, ir, prog, args):
        self.ir = ir
        self.prog = prog
        self.args = args
        self.r = ir.r
        self.out = []
        self.types = {}
        self.consts = {}
        for o in ir.objects():
            t = ir.nt(o)
            if t in ('Type_Header', 'Type_Struct', 'Type_Enum', 'Type_Error', 'Type_Extern', 'Type_Package',
                     'Type_Parser', 'Type_Control', 'P4Parser', 'P4Control'):
                self.types[o['name']] = o
            elif t == 'Declaration_Constant':
                self.consts[o['name']] = o
        self.stages = {}
        self.apply_sites = 0
        self.actions = {}
        self.tables = {}
        self.locals = []
        self.action_params = {}
        self.locals_names = set()

    def resolve_type(self, t):
        t = self.r(t)
        if t is None:
            return None
        nt = t.get('Node_Type')
        if nt == 'Type_Name':
            name = self.r(t['path'])['name']
            if name in self.types:
                return self.types[name]
            return t
        return t

    def width(self, t):
        t = self.resolve_type(t)
        nt = t.get('Node_Type')
        if nt == 'Type_Bits':
            return int(t['size'])
        if nt == 'Type_Boolean':
            return 1
        if nt == 'Type_InfInt':
            return 64
        if nt in ('Type_Header', 'Type_Struct'):
            return None
        die("unsupported type %s" % nt)

    def fields(self, tnode):
        tnode = self.resolve_type(tnode)
        return [(f['name'], self.r(f['type'])) for f in self.ir.vec(tnode['fields'])]

    def analyze(self):
        ir = self.ir
        main = [o for o in ir.objects() if ir.nt(o) == 'Declaration_Instance' and o['name'] == 'main']
        if not main:
            die("no main instance")
        main = main[0]
        mt = self.r(main['type'])
        if ir.nt(mt) != 'Type_Specialized' or self.r(self.r(mt['baseType'])['path'])['name'] != 'GraphXDP':
            die("main must be GraphXDP<H, M>(parser, control)")
        targs = ir.vec(mt['arguments'])
        self.H = self.resolve_type(targs[0])
        self.M = self.resolve_type(targs[1])
        if ir.nt(self.H) != 'Type_Struct' or ir.nt(self.M) != 'Type_Struct':
            die("GraphXDP<H, M>: H and M must be structs")
        margs = ir.vec(main['arguments'])
        pname = self.r(self.r(self.r(margs[0]['expression'])['constructedType'])['path'])['name']
        cname = self.r(self.r(self.r(margs[1]['expression'])['constructedType'])['path'])['name']
        self.parser = self.types[pname]
        self.control = self.types[cname]
        if ir.nt(self.parser) != 'P4Parser' or ir.nt(self.control) != 'P4Control':
            die("main arguments must be a parser and a control")
        pp = ir.vec(self.r(self.r(self.parser['type'])['applyParams'])['parameters'])
        self.p_pkt, self.p_hdr = pp[0]['name'], pp[1]['name']
        cp = ir.vec(self.r(self.r(self.control['type'])['applyParams'])['parameters'])
        if len(cp) != 3:
            die("GxdpRoute must have (inout H, inout M, inout gxdp_std_t)")
        self.c_hdr, self.c_meta, self.c_std = cp[0]['name'], cp[1]['name'], cp[2]['name']
        self.STD = self.resolve_type(cp[2]['type'])
        if self.STD.get('name') != 'gxdp_std_t':
            die("third control parameter must be gxdp_std_t")
        slots = {}
        for d in ir.vec(self.control['controlLocals']):
            if ir.nt(d) == 'P4Action':
                self.actions[d['name']] = d
        for d in ir.vec(self.control['controlLocals']):
            nt = ir.nt(d)
            if nt == 'Declaration_Instance':
                tn = self.r(self.r(d['type'])['path'])['name']
                if tn != 'Stage':
                    die("unsupported extern instance %s of type %s" % (d['name'], tn))
                a = ir.vec(d['arguments'])
                if len(a) != 1 or ir.nt(a[0]['expression']) != 'Constant':
                    die("Stage(%s): slot must be a constant" % d['name'])
                slot = int(self.r(a[0]['expression'])['value'])
                if slot in slots:
                    die("slot %d used by both %s and %s" % (slot, slots[slot], d['name']))
                slots[slot] = d['name']
                self.stages[d['name']] = dict(slot=slot, name=ir.ext_name(d),
                                              tenant=ir.ann_str(d, 'gxdp_tenant'))
            elif nt == 'P4Action':
                self.actions[d['name']] = d
            elif nt == 'P4Table':
                self.tables[d['name']] = self.table_info(d)
            elif nt == 'Declaration_Variable':
                self.locals.append(d)
                self.locals_names.add(d['name'])
            else:
                die("unsupported control-local %s" % nt)
        if not self.stages:
            die("no Stage instances declared")
        self.nslots = max(slots) + 1

    def table_info(self, t):
        ir = self.ir
        info = dict(node=t, name=ir.ext_name(t), ir_name=t['name'], key=[], actions=[], default=None,
                    default_const=False, entries=None, size=1024, tenant=ir.ann_str(t, 'gxdp_tenant'))
        for p in ir.vec(self.r(t['properties'])['properties']):
            pn, val = p['name'], self.r(p['value'])
            if pn == 'key':
                for ke in ir.vec(val['keyElements']):
                    mk = self.r(self.r(ke['matchType'])['path'])['name']
                    info['key'].append((self.r(ke['expression']), mk))
            elif pn == 'actions':
                for ale in ir.vec(val['actionList']):
                    mce = self.r(ale['expression'])
                    info['actions'].append(self.r(self.r(mce['method'])['path'])['name'])
            elif pn == 'default_action':
                info['default'] = self.r(val['expression'])
                info['default_const'] = bool(p.get('isConstant'))
            elif pn == 'entries':
                ents = []
                for e in ir.vec(val['entries']):
                    keys = ir.vec(self.r(e['keys'])['components'])
                    ents.append((keys, self.r(e['action'])))
                info['entries'] = ents
                info['entries_const'] = bool(p.get('isConstant'))
            elif pn == 'size':
                info['size'] = int(self.r(val['expression'])['value'])
            elif pn in ('implementation', 'counters', 'meters', 'psa_direct_counter'):
                die("table %s: property %s not supported" % (info['name'], pn))
        union = ['_NoAction']
        cp_name = {'_NoAction': '_NoAction'}
        for a in info['actions']:
            if a.startswith('NoAction'):
                continue
            union.append(a)
            nm = ir.ext_name(self.r(self.actions_by_name()[a])) if a in self.actions_by_name() else a
            if nm in cp_name.values():
                nm = a
            cp_name[a] = nm
        info['union'] = union
        info['cp_name'] = cp_name
        if info['entries'] is not None and not info.get('entries_const', True):
            die("table %s: only const entries are supported" % info['name'])
        kinds = {mk for _, mk in info['key']}
        info['compiled'] = info['entries'] is not None or not info['key']
        if not info['compiled']:
            if kinds - {'exact', 'lpm'}:
                die("table %s: map-backed tables support exact/lpm keys only; use const entries for %s"
                    % (info['name'], ','.join(kinds - {'exact', 'lpm'})))
            if 'lpm' in kinds and (len(info['key']) != 1):
                die("table %s: an lpm table must have exactly one key field" % info['name'])
        return info

    def is_noaction(self, name):
        return name.startswith('NoAction')

    def actions_by_name(self):
        return self.actions

    def ex(self, e):
        e = self.r(e)
        nt = e['Node_Type']
        if nt == 'Constant':
            return cconst(e['value'])
        if nt == 'BoolLiteral':
            return '1' if e['value'] else '0'
        if nt == 'PathExpression':
            name = self.r(e['path'])['name']
            if name == self.c_hdr or name == self.p_hdr:
                return 'h'
            if name == self.c_meta:
                return 'meta->u'
            if name == self.c_std:
                return 'meta->std'
            if name in self.action_params:
                return self.action_params[name]
            if name in self.locals_names:
                return name
            if name in self.consts:
                return self.ex(self.consts[name]['initializer'])
            die("unknown identifier %s" % name)
        if nt == 'Member':
            base = self.r(e['expr'])
            m = e['member']
            if self.ir.nt(base) == 'MethodCallExpression':
                if m in ('hit', 'miss'):
                    call = self.table_apply_call(base)
                    return call if m == 'hit' else '(!%s)' % call
                die("unsupported member %s of a method call" % m)
            if self.ir.nt(base) == 'TypeNameExpression':
                die("enum/error members not supported (%s)" % m)
            b = self.ex(base)
            return '%s->%s' % (b, m) if b == 'h' else '%s.%s' % (b, m)
        if nt == 'MethodCallExpression':
            meth = self.r(e['method'])
            if self.ir.nt(meth) == 'Member':
                mn = meth['member']
                tgt = self.r(meth['expr'])
                if mn == 'isValid':
                    return '%s.ebpf_valid' % self.ex(tgt)
                if mn == 'apply' and self.is_table(tgt):
                    return self.table_apply_call(e)
            die("unsupported method call in expression: %s" % self.src(e))
        if nt in BINOPS:
            l, rr = self.ex(e['left']), self.ex(e['right'])
            c = '(%s %s %s)' % (l, BINOPS[nt], rr)
            if nt in ARITH:
                return self.trunc(c, self.width(e['type']))
            return c
        if nt == 'LNot':
            return '(!%s)' % self.ex(e['expr'])
        if nt == 'Cmpl':
            return self.trunc('(~%s)' % self.ex(e['expr']), self.width(e['type']))
        if nt == 'Neg':
            return self.trunc('(-%s)' % self.ex(e['expr']), self.width(e['type']))
        if nt == 'Cast':
            w = self.width(e['destType'])
            inner = self.ex(e['expr'])
            if self.ir.nt(self.resolve_type(e['destType'])) == 'Type_Boolean':
                return '(%s != 0)' % inner
            return '((%s)(%s & %s))' % (ctype(w), inner, mask(min(w, 64)))
        if nt == 'Slice':
            hi, lo = int(self.r(e['e1'])['value']), int(self.r(e['e2'])['value'])
            return '((%s)((%s >> %d) & %s))' % (ctype(hi - lo + 1), self.ex(e['e0']), lo, mask(hi - lo + 1))
        if nt == 'Mux':
            return '(%s ? %s : %s)' % (self.ex(e['e0']), self.ex(e['e1']), self.ex(e['e2']))
        if nt == 'Concat':
            wr = self.width(self.r(e['right'])['type'])
            return self.trunc('(((__u64)%s << %d) | %s)' % (self.ex(e['left']), wr, self.ex(e['right'])),
                              self.width(e['type']))
        die("unsupported expression %s: %s" % (nt, self.src(e)))

    def trunc(self, c, w):
        if w is None or w >= 64:
            return c
        return '(%s & %s)' % (c, mask(w))

    def src(self, n):
        n = self.r(n)
        si = n.get('Source_Info') or {}
        return si.get('source_fragment', n.get('Node_Type', '?'))

    def is_table(self, pe):
        pe = self.r(pe)
        return self.ir.nt(pe) == 'PathExpression' and self.r(pe['path'])['name'] in self.tables

    def is_stage(self, pe):
        pe = self.r(pe)
        return self.ir.nt(pe) == 'PathExpression' and self.r(pe['path'])['name'] in self.stages

    def table_apply_call(self, mce):
        meth = self.r(mce['method'])
        tname = self.r(self.r(meth['expr'])['path'])['name']
        return 'gx_tbl_%s(ctx, meta, h)' % self.tables[tname]['ir_name']

    def st(self, s, ind):
        s = self.r(s)
        nt = s['Node_Type']
        pad = '    ' * ind
        if nt == 'BlockStatement':
            out = []
            for c in self.ir.vec(s['components']):
                out += self.st(c, ind)
            return out
        if nt == 'EmptyStatement':
            return []
        if nt == 'AssignmentStatement':
            lhs = self.r(s['left'])
            w = self.width(lhs['type'])
            rhs = self.ex(s['right'])
            if self.ir.nt(self.resolve_type(lhs['type'])) == 'Type_Boolean':
                w = None
            if w is not None and w not in (8, 16, 32, 64):
                rhs = '(%s & %s)' % (rhs, mask(w))
            return ['%s%s = %s;' % (pad, self.ex(lhs), rhs)]
        if nt == 'IfStatement':
            out = ['%sif (%s) {' % (pad, self.ex(s['condition']))]
            out += self.st(s['ifTrue'], ind + 1)
            if s.get('ifFalse') is not None:
                els = self.st(s['ifFalse'], ind + 1)
                if els:
                    out.append('%s} else {' % pad)
                    out += els
            out.append('%s}' % pad)
            return out
        if nt == 'SwitchStatement':
            out = ['%sswitch (%s) {' % (pad, self.ex(s['expression']))]
            for c in self.ir.vec(s['cases']):
                lab = self.r(c['label'])
                if self.ir.nt(lab) == 'DefaultExpression':
                    out.append('%sdefault:' % pad)
                elif self.ir.nt(lab) == 'Constant':
                    out.append('%scase %s:' % (pad, cconst(lab['value'])))
                else:
                    die("switch: only constant labels are supported (action_run is not)")
                if c.get('statement') is not None:
                    out.append('%s{' % pad)
                    out += self.st(c['statement'], ind + 1)
                    out.append('%s}' % pad)
                    out.append('%sbreak;' % pad)
            out.append('%s}' % pad)
            return out
        if nt == 'MethodCallStatement':
            mce = self.r(s['methodCall'])
            meth = self.r(mce['method'])
            if self.ir.nt(meth) == 'Member':
                mn = meth['member']
                tgt = self.r(meth['expr'])
                if mn == 'apply' and self.is_stage(tgt):
                    if self.action_params:
                        die("Stage.apply() inside an action is not allowed")
                    stg = self.stages[self.r(tgt['path'])['name']]
                    self.apply_sites += 1
                    return ['%s/* Stage %s */' % (pad, stg['name']),
                            '%sGXDP_CALL_SLOT(%d, stage_%d);' % (pad, stg['slot'], stg['slot'])]
                if mn == 'apply' and self.is_table(tgt):
                    return ['%s%s;' % (pad, self.table_apply_call(mce))]
                if mn in ('setValid', 'setInvalid'):
                    return ['%s%s.ebpf_valid = %d;' % (pad, self.ex(tgt), 1 if mn == 'setValid' else 0)]
                die("unsupported method %s in %s" % (mn, self.src(s)))
            if self.ir.nt(meth) == 'PathExpression':
                an = self.r(meth['path'])['name']
                if an in self.actions:
                    args = [self.ex(a['expression']) for a in self.ir.vec(mce['arguments'])]
                    return ['%sgx_act_%s(%s);' % (pad, an, ', '.join(['ctx', 'meta', 'h'] + args))]
            die("unsupported statement: %s" % self.src(s))
        if nt in ('ReturnStatement', 'ExitStatement'):
            return ['%sreturn -1;' % pad]
        if nt == 'Declaration_Variable':
            self.locals_names.add(s['name'])
            w = self.width(s['type'])
            init = ' = %s' % self.ex(s['initializer']) if s.get('initializer') else ' = 0'
            return ['%s%s %s%s;' % (pad, ctype(w), s['name'], init)]
        die("unsupported statement %s: %s" % (nt, self.src(s)))

    def emit_headers(self):
        o = self.out
        o.append('/* ---- headers (one C struct per P4 header, host byte order) ---- */')
        emitted = set()
        for fname, ftype in self.fields(self.H):
            t = self.resolve_type(ftype)
            nt = self.ir.nt(t)
            if nt not in ('Type_Header', 'Type_Struct'):
                die("headers struct field %s: header stacks/unions and scalars are not supported" % fname)
            if t['name'] in emitted:
                continue
            emitted.add(t['name'])
            o.append('struct %s {' % t['name'])
            for f, ft in self.fields(t):
                w = self.width(ft)
                if w is None:
                    die("nested struct in header %s.%s not supported" % (t['name'], f))
                o.append('    %-6s %s;%s' % (ctype(w), f, '' if w in (8, 16, 32, 64) else '  /* bit<%d> */' % w))
            if nt == 'Type_Header':
                o.append('    __u8   ebpf_valid;')
            o.append('};')
        o.append('struct %s {' % self.H['name'])
        for fname, ftype in self.fields(self.H):
            o.append('    struct %s %s;' % (self.resolve_type(ftype)['name'], fname))
        o.append('};')
        o.append('')

    def emit_parser(self):
        o = self.out
        ir = self.ir
        o.append('/* ---- parser: runs at the start of every pass ---- */')
        o.append('static __always_inline int gx_parse(struct xdp_md *ctx, struct %s *h)' % self.H['name'])
        o.append('{')
        o.append('    const __u8 *data = (const __u8 *)(long)ctx->data;')
        o.append('    const __u8 *end  = (const __u8 *)(long)ctx->data_end;')
        o.append('    const __u8 *p;')
        o.append('    __u32 off = 0;')
        o.append('    (void)p; (void)off;')
        o.append('    goto st_start;')
        for stt in ir.vec(self.parser['states']):
            name = stt['name']
            if name in ('accept', 'reject'):
                continue
            o.append('st_%s: ;' % name)
            for c in ir.vec(stt['components']):
                o += self.parser_stmt(c)
            sel = stt.get('selectExpression')
            if sel is None:
                o.append('    goto st_reject;')
                continue
            sel = self.r(sel)
            if ir.nt(sel) == 'PathExpression':
                o.append('    goto st_%s;' % self.r(sel['path'])['name'])
            elif ir.nt(sel) == 'SelectExpression':
                comps = ir.vec(self.r(sel['select'])['components'])
                for case in ir.vec(sel['selectCases']):
                    cond = self.keyset_cond(comps, self.r(case['keyset']))
                    tgt = self.r(self.r(case['state'])['path'])['name']
                    if cond == '1':
                        o.append('    goto st_%s;' % tgt)
                        break
                    o.append('    if (%s) goto st_%s;' % (cond, tgt))
                else:
                    o.append('    goto st_reject;')
            else:
                die("unsupported parser transition %s" % ir.nt(sel))
        o.append('st_accept:')
        o.append('    return 1;')
        o.append('st_reject:')
        o.append('    return 0;')
        o.append('}')
        o.append('')

    def keyset_cond(self, comps, ks):
        ir = self.ir
        nt = ir.nt(ks)
        if nt == 'DefaultExpression':
            return '1'
        if nt == 'ListExpression':
            parts = [self.keyset_cond([c], k) for c, k in zip(comps, ir.vec(ks['components']))]
            parts = [p for p in parts if p != '1']
            return '(%s)' % ' && '.join(parts) if parts else '1'
        if len(comps) != 1:
            die("select keyset arity mismatch")
        sel = self.ex(comps[0])
        if nt == 'Constant':
            return '(%s == %s)' % (sel, cconst(ks['value']))
        if nt == 'Mask':
            return '((%s & %s) == (%s & %s))' % (sel, self.ex(ks['right']), self.ex(ks['left']), self.ex(ks['right']))
        if nt == 'Range':
            return '(%s >= %s && %s <= %s)' % (sel, self.ex(ks['left']), sel, self.ex(ks['right']))
        die("unsupported keyset %s" % nt)

    def parser_stmt(self, c):
        ir = self.ir
        c = self.r(c)
        nt = ir.nt(c)
        out = []
        if nt == 'MethodCallStatement':
            mce = self.r(c['methodCall'])
            meth = self.r(mce['method'])
            if ir.nt(meth) == 'Member' and meth['member'] == 'extract':
                args = ir.vec(mce['arguments'])
                if len(args) != 1:
                    die("extract with varbit not supported")
                tgt = self.r(args[0]['expression'])
                htype = self.resolve_type(tgt['type'])
                if ir.nt(htype) != 'Type_Header':
                    die("extract target must be a header")
                flds = [(f, self.width(ft)) for f, ft in self.fields(htype)]
                nbits = sum(w for _, w in flds)
                if nbits % 8:
                    die("header %s is %d bits, not byte aligned" % (htype['name'], nbits))
                nbytes = nbits // 8
                dst = self.ex(tgt)
                out.append('    /* extract %s (%d bytes) */' % (self.src(tgt), nbytes))
                out.append('    p = data + off;')
                out.append('    if (p + %d > end) goto st_reject;' % nbytes)
                b = 0
                for f, w in flds:
                    b0, b1 = b // 8, (b + w - 1) // 8
                    n = b1 - b0 + 1
                    if n > 8:
                        die("field %s.%s spans %d bytes (max 8)" % (htype['name'], f, n))
                    terms = ['((__u64)p[%d] << %d)' % (b0 + i, 8 * (n - 1 - i)) for i in range(n)]
                    shift = (b1 + 1) * 8 - (b + w)
                    v = '(%s)' % ' | '.join(terms)
                    if shift:
                        v = '(%s >> %d)' % (v, shift)
                    if w < 64:
                        v = '(%s & %s)' % (v, mask(w))
                    out.append('    %s.%s = (%s)%s;' % (dst, f, ctype(w), v))
                    b += w
                out.append('    %s.ebpf_valid = 1;' % dst)
                out.append('    off += %d;' % nbytes)
                return out
            if ir.nt(meth) == 'Member' and meth['member'] == 'advance':
                a = self.r(ir.vec(mce['arguments'])[0]['expression'])
                if ir.nt(a) != 'Constant' or int(a['value']) % 8:
                    die("advance() needs a constant multiple of 8 bits")
                out.append('    off += %d;' % (int(a['value']) // 8))
                return out
            die("unsupported parser statement: %s" % self.src(c))
        if nt == 'AssignmentStatement':
            return self.st(c, 1)
        die("unsupported parser statement %s" % nt)

    def emit_actions(self):
        o = self.out
        o.append('/* ---- actions ---- */')
        for name, a in self.actions.items():
            if self.is_noaction(name):
                continue
            params = self.ir.vec(self.r(a['parameters'])['parameters'])
            self.action_params = {p['name']: 'p_' + p['name'] for p in params}
            sig = ['struct xdp_md *ctx', 'struct pkt_metadata *meta', 'struct %s *h' % self.H['name']]
            sig += ['%s p_%s' % (ctype(self.width(p['type'])), p['name']) for p in params]
            o.append('static __always_inline void gx_act_%s(%s)' % (name, ', '.join(sig)))
            o.append('{')
            o.append('    (void)ctx; (void)meta; (void)h;')
            o += self.st(a['body'], 1)
            o.append('}')
            self.action_params = {}
        o.append('')

    def action_call(self, mce, argsrc):
        mce = self.r(mce)
        an = self.r(self.r(mce['method'])['path'])['name']
        if self.is_noaction(an):
            return None
        args = [self.ex(a['expression']) for a in self.ir.vec(mce['arguments'])]
        return 'gx_act_%s(%s);' % (an, ', '.join(['ctx', 'meta', 'h'] + args))

    def emit_tables(self):
        o = self.out
        for tn, t in self.tables.items():
            o.append('/* ---- table %s%s ---- */' % (t['name'], ' (compiled)' if t['compiled'] else ' (map-backed)'))
            if not t['compiled']:
                self.emit_table_maps(t)
            o.append('static __always_inline int gx_tbl_%s(struct xdp_md *ctx, struct pkt_metadata *meta, struct %s *h)'
                     % (t['ir_name'], self.H['name']))
            o.append('{')
            o.append('    (void)ctx; (void)meta; (void)h;')
            if t['compiled']:
                self.emit_table_compiled(t)
            else:
                self.emit_table_lookup(t)
            o.append('}')
            o.append('')

    def emit_table_compiled(self, t):
        o = self.out
        keys = [self.ex(k) for k, _ in t['key']]
        first = True
        for ks, act in (t['entries'] or []):
            conds = []
            for (kexpr, mk), kv in zip(t['key'], ks):
                kv = self.r(kv)
                nt = self.ir.nt(kv)
                sel = self.ex(kexpr)
                if nt == 'DefaultExpression':
                    continue
                if nt == 'Constant':
                    conds.append('%s == %s' % (sel, cconst(kv['value'])))
                elif nt == 'Mask':
                    conds.append('(%s & %s) == (%s & %s)' % (sel, self.ex(kv['right']), self.ex(kv['left']), self.ex(kv['right'])))
                elif nt == 'Range':
                    conds.append('(%s >= %s && %s <= %s)' % (sel, self.ex(kv['left']), sel, self.ex(kv['right'])))
                else:
                    die("table %s: unsupported entry key %s" % (t['name'], nt))
            cond = ' && '.join(conds) if conds else '1'
            o.append('    %sif (%s) {' % ('' if first else '} else ', cond))
            call = self.action_call(act, None)
            if call:
                o.append('        ' + call)
            o.append('        return 1;')
            first = False
        if not first:
            o.append('    }')
        if t['default'] is not None:
            call = self.action_call(t['default'], None)
            if call:
                o.append('    ' + call)
        o.append('    return 0;')

    def emit_table_maps(self, t):
        o = self.out
        name = t['name']
        lpm = any(mk == 'lpm' for _, mk in t['key'])
        o.append('struct %s_key {' % name)
        if lpm:
            o.append('    __u32 prefixlen;')
        for i, (kexpr, mk) in enumerate(t['key']):
            o.append('    %s field%d;' % (ctype(self.width(self.r(kexpr)['type'])), i))
        o.append('} __attribute__((packed));' if not lpm else '};')
        o.append('struct %s_value {' % name)
        o.append('    unsigned int action;')
        o.append('    union {')
        for an in t['union']:
            o.append('        struct {')
            if an != '_NoAction':
                params = self.ir.vec(self.r(self.actions[an]['parameters'])['parameters'])
                for p in params:
                    o.append('            %s %s;' % (ctype(self.width(p['type'])), p['name']))
            o.append('        } %s;' % t['cp_name'][an])
        o.append('    } u;')
        o.append('};')
        o.append('struct {')
        o.append('    __uint(type, %s);' % ('BPF_MAP_TYPE_LPM_TRIE' if lpm else 'BPF_MAP_TYPE_HASH'))
        o.append('    __type(key, struct %s_key);' % name)
        o.append('    __type(value, struct %s_value);' % name)
        o.append('    __uint(max_entries, %d);' % t['size'])
        if lpm:
            o.append('    __uint(map_flags, BPF_F_NO_PREALLOC);')
        o.append('} %s SEC(".maps");' % name)
        if not t['default_const']:
            o.append('struct {')
            o.append('    __uint(type, BPF_MAP_TYPE_ARRAY);')
            o.append('    __type(key, __u32);')
            o.append('    __type(value, struct %s_value);' % name)
            o.append('    __uint(max_entries, 1);')
            o.append('} %s_defaultAction SEC(".maps");' % name)

    def emit_table_lookup(self, t):
        o = self.out
        name = t['name']
        lpm = any(mk == 'lpm' for _, mk in t['key'])
        o.append('    struct %s_key key = {};' % name)
        for i, (kexpr, mk) in enumerate(t['key']):
            w = self.width(self.r(kexpr)['type'])
            v = self.ex(kexpr)
            if mk == 'lpm':
                o.append('    key.prefixlen = %d;' % (32 + w))
                v = {8: v, 16: 'bpf_htons(%s)' % v, 32: 'bpf_htonl(%s)' % v, 64: 'bpf_cpu_to_be64(%s)' % v}.get(
                    (8 if w <= 8 else 16 if w <= 16 else 32 if w <= 32 else 64), v)
            o.append('    key.field%d = %s;' % (i, v))
        o.append('    struct %s_value *v = bpf_map_lookup_elem(&%s, &key);' % (name, name))
        o.append('    int hit = v != NULL;')
        if not t['default_const']:
            o.append('    if (!v) {')
            o.append('        __u32 z = 0;')
            o.append('        v = bpf_map_lookup_elem(&%s_defaultAction, &z);' % name)
            o.append('        if (v && v->action == 0) v = NULL;   /* 0 = compiled default (see docs) */')
            o.append('    }')
        o.append('    if (v) {')
        o.append('        switch (v->action) {')
        for idx, an in enumerate(t['union']):
            if an == '_NoAction':
                o.append('        case 0: break;')
                continue
            params = self.ir.vec(self.r(self.actions[an]['parameters'])['parameters'])
            args = ['ctx', 'meta', 'h'] + ['v->u.%s.%s' % (t['cp_name'][an], p['name']) for p in params]
            o.append('        case %d: gx_act_%s(%s); break;' % (idx, an, ', '.join(args)))
        o.append('        default: break;')
        o.append('        }')
        o.append('        return hit;')
        o.append('    }')
        if t['default'] is not None:
            call = self.action_call(t['default'], None)
            if call:
                o.append('    ' + call)
        o.append('    return 0;')

    def emit_pass(self):
        o = self.out
        o.append('/* ---- one pass of the NF graph: the P4 apply block ---- */')
        o.append('static __always_inline int gx_pass(struct xdp_md *ctx, struct pkt_metadata *meta)')
        o.append('{')
        if self.args.contract_h:
            o.append('    /* The parsed headers live in the shared record. Parse only when the record')
            o.append('     * does not hold this contract\'s parse: on the first pass, or after a stage')
            o.append('     * declared it stale. A returning pass otherwise reuses it. */')
            o.append('    struct %s *h = (struct %s *)meta->hdr;' % (self.H['name'], self.H['name']))
            o.append('    _Static_assert(sizeof(struct %s) == sizeof(GXDP_HDR_T), "dispatcher headers are not the contract headers");' % self.H['name'])
            o.append('    if (meta->parse_id != GXDP_HDR_ID) {')
            o.append('        struct p4c_ctx c = { .data = (void *)(long)ctx->data,')
            o.append('                             .data_end = (void *)(long)ctx->data_end,')
            o.append('                             .len = (u32)((long)ctx->data_end - (long)ctx->data),')
            o.append('                             .recirculate = 0, .meta = meta, .xdp = ctx,')
            o.append('                             .ingress_ifindex = ctx->ingress_ifindex };')
            o.append('        u32 len = 0;')
            o.append('        __u32 pz = 0;')
            o.append('        __u64 *pc = bpf_map_lookup_elem(&parse_stats, &pz);')
            o.append('        if (pc) (*pc)++;')
            o.append('        if (!gxdp_parse(&c, (GXDP_HDR_T *)meta->hdr, &len)) {')
            o.append('            io_inc(3);')
            o.append('            return GXDP_ON_REJECT;')
            o.append('        }')
            o.append('        meta->parse_id = GXDP_HDR_ID;')
            o.append('        meta->parse_len = len;')
            o.append('    }')
        else:
            o.append('    struct %s hs;' % self.H['name'])
            o.append('    struct %s *h = &hs;' % self.H['name'])
            o.append('    __builtin_memset(h, 0, sizeof(hs));')
            o.append('    if (!gx_parse(ctx, h)) {')
            o.append('        io_inc(3);')
            o.append('        return GXDP_ON_REJECT;')
            o.append('    }')
        for d in self.locals:
            w = self.width(d['type'])
            o.append('    %s %s = %s;' % (ctype(w), d['name'], self.ex(d['initializer']) if d.get('initializer') else '0'))
        body = self.st(self.control['body'], 1)
        o += body
        o.append('    return -1;')
        o.append('}')
        o.append('')

    def emit_entry(self):
        o = self.out
        o.append('SEC("xdp")')
        o.append('int xdp_dispatcher(struct xdp_md *ctx)')
        o.append('{')
        o.append('    __u32 zero = 0;')
        o.append('    struct pkt_metadata *meta = bpf_map_lookup_elem(&pkt_meta_map, &zero);')
        o.append('    if (!meta)')
        o.append('        return XDP_PASS;')
        o.append('    io_inc(0);')
        o.append('    gap_record();')
        o.append('    /* both metadata sets start at zero, and there is no shared parse yet */')
        o.append('    __builtin_memset(meta, 0, __builtin_offsetof(struct pkt_metadata, hdr));')
        o.append('    #pragma unroll')
        o.append('    for (int pass = 0; pass <= MAX_CYCLES; pass++) {')
        o.append('        meta->std.pass = pass;')
        o.append('        meta->std.recirc = 0;')
        o.append('        int rc = gx_pass(ctx, meta);')
        o.append('        if (rc >= 0)')
        o.append('            return rc;')
        o.append('        if (meta->std.drop || !meta->std.recirc)')
        o.append('            break;')
        o.append('        io_inc(4);')
        o.append('    }')
        o.append('    if (meta->std.drop) {')
        o.append('        io_inc(1);')
        o.append('        return XDP_DROP;')
        o.append('    }')
        o.append('    return do_egress(ctx, meta);')
        o.append('}')
        o.append('')
        o.append('char _license[] SEC("license") = "GPL";')

    def compile(self):
        self.analyze()
        body = Compiler.__dict__
        o = self.out
        o.append('// SPDX-License-Identifier: GPL-2.0-only OR Apache-2.0')
        o.append('// GENERATED by gxdp_dispc.py from %s -- do not edit by hand.' % self.prog)
        o.append('// Dispatcher: %d slots, MAX_CYCLES default %d.' % (self.nslots, self.args.max_cycles))
        o.append('#include "gxdp_meta.h"')
        o.append('#define GXDP_NSLOTS %d' % self.nslots)
        o.append('#ifndef MAX_CYCLES')
        o.append('#define MAX_CYCLES %d' % self.args.max_cycles)
        o.append('#endif')
        o.append('#ifndef GXDP_ON_REJECT')
        o.append('#define GXDP_ON_REJECT XDP_DROP       /* parser reject: drop (P4 filter semantics) */')
        o.append('#endif')
        o.append('#define GXDP_APPLY_SITES __GXDP_APPLY_SITES__')
        o.append('#include "gxdp_rt.h"')
        o.append('')
        if self.args.contract_h:
            o.append('#include "%s"' % os.path.basename(self.args.contract_h))
            o.append('')
        else:
            self.emit_headers()
        o.append('/* ---- freplace slots ---- */')
        for name, stg in sorted(self.stages.items(), key=lambda kv: kv[1]['slot']):
            o.append('GXDP_WEAK_SLOT(%d)   /* %s%s */' % (stg['slot'], stg['name'],
                                                         (' tenant ' + stg['tenant']) if stg['tenant'] else ''))
        o.append('')
        self.emit_actions()
        self.emit_tables()
        if not self.args.contract_h:
            self.emit_parser()
        self.emit_pass()
        self.emit_entry()
        text = '\n'.join(o) + '\n'
        return text.replace('__GXDP_APPLY_SITES__', str(max(self.apply_sites, 1)))

    def contract_p4(self, src):
        m = re.search(r'^[ \t]*control\s+\w+\s*\(', src, flags=re.M)
        if not m:
            die("contract: no control found in the dispatcher program")
        head = src[:m.start()]
        if '"graphxdp.p4"' not in head:
            die('contract: expected #include "graphxdp.p4" before the first control')
        head = head.replace('#include "graphxdp.p4"', '#include <core.p4>\n#include <ebpf_model.p4>')
        if not re.search(r'\bparser\s+%s\b' % re.escape(self.parser['name']), head):
            die("contract: parser %s must be declared before the first control" % self.parser['name'])
        return (head.rstrip() + '\n\n/* ---- generated: contract wrapper ---- */\n'
                'control gxdp_contract_pipe(inout %s gx_h, out bool pass) { apply { pass = true; } }\n'
                'ebpfFilter(%s(), gxdp_contract_pipe()) main;\n' % (self.H['name'], self.parser['name']))

    def owners(self):
        tenants = {}
        slot_owner = {}
        tables = {}
        for name, stg in self.stages.items():
            if stg['tenant']:
                tenants.setdefault(stg['tenant'], {'ordinal': len(tenants)})
                slot_owner[str(stg['slot'])] = stg['tenant']
        for t in self.tables.values():
            if t['tenant']:
                tenants.setdefault(t['tenant'], {'ordinal': len(tenants)})
            tables[t['name']] = {'tenant': t['tenant'] or 'operator', 'compiled': t['compiled'],
                                 'actions': [t['cp_name'][a] for a in t['union'] if a != '_NoAction']}
        if not tenants:
            return None
        return {'tenants': tenants, 'slot_owner': slot_owner,
                'stages': {stg['name']: stg['slot'] for stg in self.stages.values()},
                'tables': tables}


def main():
    ap = argparse.ArgumentParser(description='P4 graph -> dispatcher C (GraphXDP)', formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('prog')
    ap.add_argument('-o', '--outdir', required=True)
    ap.add_argument('--std', default=os.path.join(HERE, 'p4include', 'gxdp_std_meta.p4'))
    ap.add_argument('--user', default=None, help='user metadata set (default: nf_meta.p4 next to PROG)')
    ap.add_argument('-I', action='append', default=[], dest='incs')
    ap.add_argument('--max-cycles', type=int, default=1)
    ap.add_argument('--p4test', default=os.environ.get('P4TEST', 'p4test'))
    ap.add_argument('--keep-json', action='store_true')
    ap.add_argument('--emit-contract', default=None, metavar='FILE.p4',
                    help='only write the header-contract P4 program derived from PROG and exit')
    ap.add_argument('--contract-h', default=None, metavar='FILE.h',
                    help='contract header generated from --emit-contract output by '
                         'p4c-ebpf --target graphxdp-v2: enables the shared parse')
    args = ap.parse_args()

    prog = os.path.abspath(args.prog)
    base = os.path.splitext(os.path.basename(prog))[0]
    os.makedirs(args.outdir, exist_ok=True)
    user = args.user or os.path.join(os.path.dirname(prog), 'nf_meta.p4')
    if not os.path.exists(user):
        die("user metadata set not found: %s (pass --user)" % user)

    jpath = os.path.join(args.outdir, base + '.ir.json')
    cmd = [args.p4test, '-I', os.path.join(HERE, 'p4include'), '-I', os.path.dirname(prog)]
    for i in args.incs:
        cmd += ['-I', i]
    cmd += ['--Wdisable=unused', '--preferSwitch',
            '--excludeMidendPasses', 'SynthesizeActions,MoveActionsToTables',
            prog, '--toJSON', jpath]
    rc = subprocess.run(cmd, capture_output=True, text=True)
    if rc.returncode != 0:
        sys.stderr.write(rc.stderr)
        die("p4test failed")
    if rc.stderr.strip():
        sys.stderr.write(rc.stderr)

    ir = IR(jpath)
    comp = Compiler(ir, os.path.basename(prog), args)
    if args.emit_contract:
        comp.analyze()
        open(args.emit_contract, 'w').write(comp.contract_p4(open(prog).read()))
        if not args.keep_json:
            os.unlink(jpath)
        return
    text = comp.compile()

    std_name, std_fields, _ = gxdp_meta.parse(args.std)
    user_name, user_fields, _ = gxdp_meta.parse(user)
    ir_std = [(f, comp.width(t)) for f, t in comp.fields(comp.STD)]
    ir_user = [(f, comp.width(t)) for f, t in comp.fields(comp.M)]
    if ir_std != std_fields:
        die("gxdp_std_t in the program differs from %s" % args.std)
    if comp.M['name'] != user_name or ir_user != user_fields:
        die("user metadata struct %s in the program differs from %s" % (comp.M['name'], user))
    hdr = subprocess.run([sys.executable, os.path.join(HERE, 'gxdp_meta.py'), args.std, user],
                         capture_output=True, text=True, check=True).stdout
    open(os.path.join(args.outdir, 'gxdp_meta.h'), 'w').write(hdr)
    open(os.path.join(args.outdir, base + '.c'), 'w').write(text)
    own = comp.owners()
    if own:
        json.dump(own, open(os.path.join(args.outdir, base + '.owners.json'), 'w'), indent=1)
    if not args.keep_json:
        os.unlink(jpath)
    slots = ', '.join('%s=%d' % (s['name'], s['slot']) for s in sorted(comp.stages.values(), key=lambda s: s['slot']))
    tabs = ', '.join('%s(%s)' % (t['name'], 'const' if t['compiled'] else 'map') for t in comp.tables.values())
    sys.stderr.write('gxdp_dispc: %s -> %s/%s.c  slots[%s]  tables[%s]  apply-sites=%d%s\n'
                     % (os.path.basename(prog), args.outdir, base, slots, tabs or '-', comp.apply_sites,
                        '  owners.json' if own else ''))


if __name__ == '__main__':
    main()
