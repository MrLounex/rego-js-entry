// Rego (OPA policy language) interpreter in dependency-free JavaScript.
// Export: evaluateRego(policy, input, data) -> value of the `result` rule, or null.
'use strict';

const UNDEF = Symbol('undef');
class Undef extends Error {}
const undef = () => { throw new Undef(); };

// ---------- values ----------
const isObj = v => v !== null && typeof v === 'object' && !Array.isArray(v) && !(v instanceof Set);
const isSet = v => v instanceof Set;
function keyOf(v) {
  if (v === null) return 'null';
  if (Array.isArray(v)) return '[' + v.map(keyOf).join(',') + ']';
  if (isSet(v)) return '{' + [...v].map(keyOf).sort().join(',') + '}';
  if (isObj(v)) return '{' + Object.keys(v).sort().map(k => JSON.stringify(k) + ':' + keyOf(v[k])).join(',') + '}';
  return JSON.stringify(v);
}
function eq(a, b) { return keyOf(a) === keyOf(b); }
function cmp(a, b) {
  const rank = v => v === null ? 0 : typeof v === 'boolean' ? 1 : typeof v === 'number' ? 2 : typeof v === 'string' ? 3 : Array.isArray(v) ? 4 : isSet(v) ? 5 : 6;
  const ra = rank(a), rb = rank(b);
  if (ra !== rb) return ra - rb;
  if (typeof a === 'number' || typeof a === 'string') return a < b ? -1 : a > b ? 1 : 0;
  if (typeof a === 'boolean') return a === b ? 0 : a ? 1 : -1;
  const ka = keyOf(a), kb = keyOf(b);
  return ka < kb ? -1 : ka > kb ? 1 : 0;
}
const truthy = v => v !== false && v !== undefined;
function toJSONable(v) {
  if (isSet(v)) return [...v].sort(cmp).map(toJSONable);
  if (Array.isArray(v)) return v.map(toJSONable);
  if (isObj(v)) { const o = {}; for (const k of Object.keys(v)) o[k] = toJSONable(v[k]); return o; }
  return v;
}
function entriesOf(v) { // [key, value] pairs for iteration
  if (Array.isArray(v)) return v.map((x, i) => [i, x]);
  if (isSet(v)) return [...v].map(x => [x, x]);
  if (isObj(v)) return Object.keys(v).map(k => [k, v[k]]);
  if (typeof v === 'string') return [...v].map((c, i) => [i, c]);
  return undef();
}
function getMember(v, k) {
  if (Array.isArray(v)) { if (Number.isInteger(k) && k >= 0 && k < v.length) return v[k]; return undef(); }
  if (isSet(v)) { for (const x of v) if (eq(x, k)) return x; return undef(); }
  if (isObj(v)) { const key = typeof k === 'string' ? k : String(k); if (Object.prototype.hasOwnProperty.call(v, key)) return v[key]; return undef(); }
  if (typeof v === 'string' && Number.isInteger(k) && v[k] !== undefined) return v[k];
  return undef();
}

// ---------- lexer ----------
const KEYWORDS = new Set(['package', 'import', 'default', 'else', 'if', 'contains', 'some', 'every', 'in', 'not', 'with', 'as', 'true', 'false', 'null']);
function lex(src) {
  const toks = []; let i = 0;
  while (i < src.length) {
    const c = src[i];
    if (c === '#') { while (i < src.length && src[i] !== '\n') i++; continue; }
    if (/\s/.test(c)) { i++; continue; }
    if (/[0-9]/.test(c) || (c === '.' && /[0-9]/.test(src[i + 1] || ''))) {
      const m = /^[0-9]*\.?[0-9]+([eE][+-]?[0-9]+)?/.exec(src.slice(i));
      toks.push({ t: 'num', v: parseFloat(m[0]) }); i += m[0].length; continue;
    }
    if (c === '"') {
      let j = i + 1, s = '';
      while (j < src.length && src[j] !== '"') { if (src[j] === '\\') { s += src[j] + src[j + 1]; j += 2; } else { s += src[j]; j++; } }
      toks.push({ t: 'str', v: JSON.parse('"' + s + '"') }); i = j + 1; continue;
    }
    if (c === '`') { const j = src.indexOf('`', i + 1); toks.push({ t: 'str', v: src.slice(i + 1, j) }); i = j + 1; continue; }
    if (/[A-Za-z_]/.test(c)) {
      const m = /^[A-Za-z_][A-Za-z0-9_]*/.exec(src.slice(i));
      const w = m[0];
      toks.push(KEYWORDS.has(w) ? { t: 'kw', v: w } : { t: 'id', v: w });
      i += w.length; continue;
    }
    const two = src.slice(i, i + 2);
    if ([':=', '==', '!=', '<=', '>='].includes(two)) { toks.push({ t: 'op', v: two }); i += 2; continue; }
    if ('=<>+-*/%,;:.()[]{}|&'.includes(c)) { toks.push({ t: 'op', v: c }); i++; continue; }
    throw new Error('unexpected character: ' + c);
  }
  toks.push({ t: 'eof', v: '' });
  return toks;
}

// ---------- parser ----------
class Parser {
  constructor(toks) { this.toks = toks; this.i = 0; }
  peek(k = 0) { return this.toks[Math.min(this.i + k, this.toks.length - 1)]; }
  next() { return this.toks[this.i++]; }
  atOp(v) { const t = this.peek(); return t.t === 'op' && t.v === v; }
  atKw(v) { const t = this.peek(); return t.t === 'kw' && t.v === v; }
  eatOp(v) { if (this.atOp(v)) { this.i++; return true; } return false; }
  eatKw(v) { if (this.atKw(v)) { this.i++; return true; } return false; }
  expectOp(v) { if (!this.eatOp(v)) throw new Error('expected ' + v + ' got ' + JSON.stringify(this.peek())); }
  expectId() { const t = this.next(); if (t.t !== 'id') throw new Error('expected identifier got ' + JSON.stringify(t)); return t.v; }

  parseProgram() {
    const prog = { package: [], rules: [] };
    if (this.eatKw('package')) {
      prog.package.push(this.expectId());
      while (this.eatOp('.')) {
        const t = this.next();
        if (t.t === 'id' || t.t === 'str') prog.package.push(t.v); else throw new Error('bad package path');
      }
    }
    while (this.peek().t !== 'eof') {
      if (this.eatOp(';')) continue;
      if (this.eatKw('import')) { // skip import path [as name]
        while (this.peek().t === 'id' || this.atOp('.') || this.peek().t === 'str') this.next();
        if (this.eatKw('as')) this.expectId();
        continue;
      }
      prog.rules.push(this.parseRule());
    }
    return prog;
  }

  parseRule() {
    const isDefault = this.eatKw('default');
    const name = this.expectId();
    const rule = { name, isDefault, kind: 'complete', key: null, value: null, args: null, body: [], elses: [] };
    if (this.atOp('(')) { // function
      rule.kind = 'function'; rule.args = [];
      this.next();
      if (!this.atOp(')')) { do { rule.args.push(this.expectId()); } while (this.eatOp(',')); }
      this.expectOp(')');
    }
    if (this.eatKw('contains')) {
      rule.kind = 'set'; rule.value = this.parseExpr();
    } else if (this.atOp('[')) {
      this.next(); rule.key = this.parseExpr(); this.expectOp(']');
      if (this.eatOp(':=') || this.eatOp('=')) { rule.kind = 'object'; rule.value = this.parseExpr(); }
      else rule.kind = 'set'; // name[key] { body } partial set
    } else if (this.eatOp(':=') || this.eatOp('=')) {
      rule.value = this.parseExpr();
    }
    if (rule.value && this.atKw('with')) rule.value = this.parseWith(rule.value);
    if (this.eatKw('if')) rule.body = this.parseBodyBlock();
    else if (this.atOp('{')) rule.body = this.parseBodyBlock();
    while (this.eatKw('else')) {
      const e = { value: null, body: [] };
      if (this.eatOp(':=') || this.eatOp('=')) e.value = this.parseExpr();
      if (this.eatKw('if')) e.body = this.parseBodyBlock();
      else if (this.atOp('{')) e.body = this.parseBodyBlock();
      rule.elses.push(e);
    }
    if (rule.kind === 'complete' && rule.value === null) rule.value = { k: 'lit', v: true };
    return rule;
  }

  parseWith(expr) {
    const mods = [];
    while (this.eatKw('with')) {
      const target = this.parseExpr();
      if (!this.eatKw('as')) throw new Error('with needs as');
      mods.push({ target, value: this.parseExpr() });
    }
    return { k: 'withExpr', expr, mods };
  }
  parseBodyBlock() {
    this.expectOp('{');
    const body = this.parseBody('}');
    this.expectOp('}');
    return body;
  }
  parseBody(endOp) {
    const stmts = [];
    while (!this.atOp(endOp) && this.peek().t !== 'eof') {
      if (this.eatOp(';')) continue;
      stmts.push(this.parseStmt());
      this.eatOp(';');
    }
    return stmts;
  }

  parseStmt() {
    if (this.eatKw('not')) return { k: 'not', expr: this.parseExpr() };
    if (this.eatKw('some')) {
      const names = [this.expectId()];
      while (this.eatOp(',')) names.push(this.expectId());
      if (this.eatKw('in')) return { k: 'somein', names, coll: this.parseExpr() };
      return { k: 'some', names };
    }
    if (this.eatKw('every')) {
      const names = [this.expectId()];
      while (this.eatOp(',')) names.push(this.expectId());
      if (!this.eatKw('in')) throw new Error('every needs in');
      const coll = this.parseExpr();
      const body = this.parseBodyBlock();
      return { k: 'every', names, coll, body };
    }
    const expr = this.parseExpr();
    if (this.eatKw('with')) {
      const mods = [];
      do {
        const target = this.parseExpr();
        if (!this.eatKw('as')) throw new Error('with needs as');
        mods.push({ target, value: this.parseExpr() });
      } while (this.eatKw('with'));
      return { k: 'with', expr, mods };
    }
    return { k: 'expr', expr };
  }

  parseExpr() { return this.parseAssign(); }
  parseAssign() {
    const left = this.parseComparison();
    if (this.atOp(':=') || this.atOp('=')) {
      const op = this.next().v;
      return { k: op === ':=' ? 'assign' : 'unify', left, right: this.parseComparison() };
    }
    return left;
  }
  parseComparison() {
    let left = this.parseAdd();
    for (;;) {
      const t = this.peek();
      if (t.t === 'op' && ['==', '!=', '<', '>', '<=', '>='].includes(t.v)) {
        this.next(); left = { k: 'bin', op: t.v, left, right: this.parseAdd() };
      } else if (this.atKw('in')) {
        this.next(); left = { k: 'in', left, right: this.parseAdd() };
      } else return left;
    }
  }
  parseAdd() {
    let left = this.parseMul();
    while (this.atOp('+') || this.atOp('-')) { const op = this.next().v; left = { k: 'bin', op, left, right: this.parseMul() }; }
    return left;
  }
  parseMul() {
    let left = this.parseUnary();
    while (this.atOp('*') || this.atOp('/') || this.atOp('%') || this.atOp('&') || (this.atOp('|') && !this.noPipe)) {
      const op = this.next().v; left = { k: 'bin', op, left, right: this.parseUnary() };
    }
    return left;
  }
  parseUnary() {
    if (this.eatOp('-')) return { k: 'neg', expr: this.parseUnary() };
    return this.parsePostfix();
  }
  parsePostfix() {
    let node = this.parsePrimary();
    for (;;) {
      if (this.atOp('.')) {
        this.next();
        const t = this.next();
        if (t.t !== 'id' && t.t !== 'kw') throw new Error('expected member name');
        node = { k: 'ref', base: node, steps: [...(node.k === 'ref' ? node.steps : []), { k: 'lit', v: t.v }] };
        if (node.base.k === 'ref') node.base = node.base.base;
      } else if (this.atOp('[')) {
        this.next(); const idx = this.parseExpr(); this.expectOp(']');
        if (node.k === 'ref') node = { k: 'ref', base: node.base, steps: [...node.steps, idx] };
        else node = { k: 'ref', base: node, steps: [idx] };
      } else if (this.atOp('(') && (node.k === 'var' || node.k === 'ref')) {
        this.next(); const args = [];
        if (!this.atOp(')')) { do { args.push(this.parseExpr()); } while (this.eatOp(',')); }
        this.expectOp(')');
        node = { k: 'call', fn: node, args };
      } else return node;
    }
  }
  parsePrimary() {
    const t = this.peek();
    if (t.t === 'num' || t.t === 'str') { this.next(); return { k: 'lit', v: t.v }; }
    if (this.eatKw('true')) return { k: 'lit', v: true };
    if (this.eatKw('false')) return { k: 'lit', v: false };
    if (this.eatKw('null')) return { k: 'lit', v: null };
    if (t.t === 'id') { this.next(); return { k: 'var', name: t.v }; }
    if (this.eatOp('(')) { const e = this.parseExpr(); this.expectOp(')'); return e; }
    if (this.atOp('[')) {
      this.next();
      if (this.eatOp(']')) return { k: 'arr', items: [] };
      const savePipe = this.noPipe; this.noPipe = true;
      const first = this.parseExpr(); this.noPipe = savePipe;
      if (this.eatOp('|')) { const body = this.parseBody(']'); this.expectOp(']'); return { k: 'arrcomp', term: first, body }; }
      const items = [first];
      while (this.eatOp(',')) { if (this.atOp(']')) break; items.push(this.parseExpr()); }
      this.expectOp(']');
      return { k: 'arr', items };
    }
    if (this.atOp('{')) {
      this.next();
      if (this.eatOp('}')) return { k: 'obj', pairs: [] };
      const savePipe2 = this.noPipe; this.noPipe = true;
      const first = this.parseExpr(); this.noPipe = savePipe2;
      if (this.eatOp('|')) { const body = this.parseBody('}'); this.expectOp('}'); return { k: 'setcomp', term: first, body }; }
      if (this.eatOp(':')) {
        const savePipe3 = this.noPipe; this.noPipe = true;
        const v = this.parseExpr(); this.noPipe = savePipe3;
        if (this.eatOp('|')) { const body = this.parseBody('}'); this.expectOp('}'); return { k: 'objcomp', key: first, value: v, body }; }
        const pairs = [[first, v]];
        while (this.eatOp(',')) { if (this.atOp('}')) break; const kk = this.parseExpr(); this.expectOp(':'); pairs.push([kk, this.parseExpr()]); }
        this.expectOp('}');
        return { k: 'obj', pairs };
      }
      const items = [first];
      while (this.eatOp(',')) { if (this.atOp('}')) break; items.push(this.parseExpr()); }
      this.expectOp('}');
      return { k: 'set', items };
    }
    throw new Error('unexpected token ' + JSON.stringify(t));
  }
}

// ---------- evaluator ----------
// env: Map name -> value (absent = unbound). Generators yield {v, env}.
const cloneEnv = env => new Map(env);

function* evalExpr(node, env, ctx) {
  switch (node.k) {
    case 'lit': yield { v: node.v, env }; return;
    case 'var': {
      if (env.has(node.name)) { yield { v: env.get(node.name), env }; return; }
      if (node.name === 'input') { yield { v: ctx.input, env }; return; }
      if (node.name === 'data') { yield { v: ctx.dataDoc, env }; return; }
      if (ctx.rules.has(node.name)) { yield { v: evalRule(node.name, ctx), env }; return; }
      return; // unbound var in value position: no solution
    }
    case 'arr': {
      let states = [{ v: [], env }];
      for (const item of node.items) {
        const next = [];
        for (const s of states) for (const r of evalExpr(item, s.env, ctx)) next.push({ v: [...s.v, r.v], env: r.env });
        states = next; if (!states.length) return;
      }
      yield* states; return;
    }
    case 'set': {
      let states = [{ v: [], env }];
      for (const item of node.items) {
        const next = [];
        for (const s of states) for (const r of evalExpr(item, s.env, ctx)) next.push({ v: [...s.v, r.v], env: r.env });
        states = next; if (!states.length) return;
      }
      for (const s of states) yield { v: new Set(s.v), env: s.env };
      return;
    }
    case 'obj': {
      let states = [{ v: {}, env }];
      for (const [kn, vn] of node.pairs) {
        const next = [];
        for (const s of states)
          for (const kr of evalExpr(kn, s.env, ctx))
            for (const vr of evalExpr(vn, kr.env, ctx)) {
              const o = { ...s.v }; o[String(kr.v)] = vr.v; next.push({ v: o, env: vr.env });
            }
        states = next; if (!states.length) return;
      }
      yield* states; return;
    }
    case 'arrcomp': case 'setcomp': case 'objcomp': {
      const out = node.k === 'objcomp' ? {} : [];
      for (const e of evalBody(node.body, cloneEnv(env), ctx)) {
        try {
          if (node.k === 'objcomp') {
            const k = firstValue(node.key, e, ctx), v = firstValue(node.value, e, ctx);
            out[String(k)] = v;
          } else out.push(firstValue(node.term, e, ctx));
        } catch (err) { if (!(err instanceof Undef)) throw err; }
      }
      yield { v: node.k === 'setcomp' ? new Set(out) : out, env };
      return;
    }
    case 'withExpr': {
      const saved = { input: ctx.input, dataDoc: ctx.dataDoc };
      try {
        for (const m of node.mods) {
          const val = firstValue(m.value, env, ctx);
          const path = refPath(m.target);
          if (path[0] === 'input') ctx.input = setPath(saved.input, path.slice(1), val);
          else if (path[0] === 'data') ctx.dataDoc = setPath(saved.dataDoc, path.slice(1), val);
        }
        ctx.cache.clear();
        yield* evalExpr(node.expr, env, ctx);
      } finally { ctx.input = saved.input; ctx.dataDoc = saved.dataDoc; ctx.cache.clear(); }
      return;
    }
    case 'ref': yield* evalRef(node, env, ctx); return;
    case 'call': yield* evalCall(node, env, ctx); return;
    case 'neg': for (const r of evalExpr(node.expr, env, ctx)) { if (typeof r.v !== 'number') continue; yield { v: -r.v, env: r.env }; } return;
    case 'assign': case 'unify': {
      for (const r of evalExpr(node.right, env, ctx)) {
        const e2 = bindPattern(node.left, r.v, cloneEnv(r.env), ctx, node.k === 'assign');
        if (e2) yield { v: true, env: e2 };
      }
      // also try left-to-right when right references vars bound by left pattern (rare)
      return;
    }
    case 'in': {
      // x in coll  |  k, v in coll (parsed as arr pattern on left)
      for (const cr of evalExpr(node.right, env, ctx)) {
        let pairs; try { pairs = entriesOf(cr.v); } catch { continue; }
        for (const [k, v] of pairs) {
          if (node.left.k === 'arr' && node.left.items.length === 2) {
            let e2 = bindPattern(node.left.items[0], k, cloneEnv(cr.env), ctx, false);
            if (e2) e2 = bindPattern(node.left.items[1], v, e2, ctx, false);
            if (e2) yield { v: true, env: e2 };
          } else {
            const e2 = bindPattern(node.left, v, cloneEnv(cr.env), ctx, false);
            if (e2) yield { v: true, env: e2 };
          }
        }
      }
      return;
    }
    case 'bin': {
      for (const l of evalExpr(node.left, env, ctx))
        for (const r of evalExpr(node.right, l.env, ctx)) {
          try { yield { v: applyBin(node.op, l.v, r.v), env: r.env }; }
          catch (err) { if (!(err instanceof Undef)) throw err; }
        }
      return;
    }
  }
  return;
}

function firstValue(node, env, ctx) {
  for (const r of evalExpr(node, env, ctx)) return r.v;
  return undef();
}

function bindPattern(node, value, env, ctx, isAssign) {
  if (node.k === 'var') {
    if (node.name === '_') return env;
    if (!isAssign && env.has(node.name)) return eq(env.get(node.name), value) ? env : null;
    env.set(node.name, value); return env;
  }
  if (node.k === 'arr') {
    if (!Array.isArray(value) || value.length !== node.items.length) return null;
    let e = env;
    for (let i = 0; i < node.items.length; i++) { e = bindPattern(node.items[i], value[i], e, ctx, isAssign); if (!e) return null; }
    return e;
  }
  if (node.k === 'obj') {
    if (!isObj(value)) return null;
    let e = env;
    for (const [kn, vn] of node.pairs) {
      let k; try { k = firstValue(kn, e, ctx); } catch { return null; }
      if (!Object.prototype.hasOwnProperty.call(value, String(k))) return null;
      e = bindPattern(vn, value[String(k)], e, ctx, isAssign); if (!e) return null;
    }
    return e;
  }
  if (node.k === 'set') {
    if (!isSet(value) || value.size !== node.items.length) return null;
    const vals = [...value]; let e = env;
    for (let i = 0; i < node.items.length; i++) { e = bindPattern(node.items[i], vals[i], e, ctx, isAssign); if (!e) return null; }
    return e;
  }
  // general expression: must equal
  try { const v = firstValue(node, env, ctx); return eq(v, value) ? env : null; }
  catch { return null; }
}

function* evalRef(node, env, ctx) {
  // data.<pkg...>.<rule> and bare rule refs handled via base
  const base = node.base;
  if (base.k === 'var' && base.name === 'data' && node.steps.every(s => s.k === 'lit')) {
    const path = node.steps.map(s => String(s.v));
    // try data document first
    try {
      let v = ctx.dataDoc;
      for (const p of path) v = getMember(v, p);
      yield { v, env }; return;
    } catch (err) { if (!(err instanceof Undef)) throw err; }
    // rule under this package: data.<package>.<rule>[...]
    const pkg = ctx.package;
    if (path.length > pkg.length && pkg.every((p, i) => path[i] === p) && ctx.rules.has(path[pkg.length])) {
      let v = evalRule(path[pkg.length], ctx);
      try { for (const p of path.slice(pkg.length + 1)) v = getMember(v, p); }
      catch (err) { if (err instanceof Undef) return; throw err; }
      yield { v, env }; return;
    }
    if (path.length >= 1 && ctx.rules.has(path[path.length - 1]) && path.length === 1) {
      yield { v: evalRule(path[0], ctx), env }; return;
    }
    return;
  }
  for (const br of evalExpr(base, env, ctx)) {
    yield* walkSteps(br.v, node.steps, 0, br.env, ctx);
  }
}
function* walkSteps(value, steps, idx, env, ctx) {
  if (idx === steps.length) { yield { v: value, env }; return; }
  const step = steps[idx];
  if (step.k === 'var' && !env.has(step.name)) {
    let pairs; try { pairs = entriesOf(value); } catch { return; }
    for (const [k, v] of pairs) {
      const e2 = cloneEnv(env); if (step.name !== '_') e2.set(step.name, k);
      yield* walkSteps(v, steps, idx + 1, e2, ctx);
    }
    return;
  }
  for (const kr of evalExpr(step, env, ctx)) {
    let v; try { v = getMember(value, kr.v); } catch { continue; }
    yield* walkSteps(v, steps, idx + 1, kr.env, ctx);
  }
}

function applyBin(op, a, b) {
  switch (op) {
    case '==': return eq(a, b);
    case '!=': return !eq(a, b);
    case '<': return cmp(a, b) < 0;
    case '>': return cmp(a, b) > 0;
    case '<=': return cmp(a, b) <= 0;
    case '>=': return cmp(a, b) >= 0;
    case '+':
      if (typeof a === 'number' && typeof b === 'number') return a + b;
      if (isSet(a) && isSet(b)) return new Set([...a, ...b]);
      return undef();
    case '-':
      if (typeof a === 'number' && typeof b === 'number') return a - b;
      if (isSet(a) && isSet(b)) return new Set([...a].filter(x => ![...b].some(y => eq(x, y))));
      return undef();
    case '*': if (typeof a === 'number' && typeof b === 'number') return a * b; return undef();
    case '/': if (typeof a === 'number' && typeof b === 'number' && b !== 0) return a / b; return undef();
    case '%': if (typeof a === 'number' && typeof b === 'number' && b !== 0) return a % b; return undef();
    case '&': if (isSet(a) && isSet(b)) return new Set([...a].filter(x => [...b].some(y => eq(x, y)))); return undef();
    case '|': if (isSet(a) && isSet(b)) return new Set([...a, ...b]); return undef();
  }
  return undef();
}

function* evalBody(stmts, env, ctx) {
  if (!stmts.length) { yield env; return; }
  const [head, ...rest] = stmts;
  for (const e of evalStmt(head, env, ctx)) yield* evalBody(rest, e, ctx);
}
function* evalStmt(stmt, env, ctx) {
  switch (stmt.k) {
    case 'expr': {
      for (const r of evalExpr(stmt.expr, env, ctx)) if (truthy(r.v)) yield r.env;
      return;
    }
    case 'not': {
      let any = false;
      for (const r of evalExpr(stmt.expr, cloneEnv(env), ctx)) { if (truthy(r.v)) { any = true; break; } }
      if (!any) yield env;
      return;
    }
    case 'some': yield env; return;
    case 'somein': {
      for (const cr of evalExpr(stmt.coll, env, ctx)) {
        let pairs; try { pairs = entriesOf(cr.v); } catch { continue; }
        for (const [k, v] of pairs) {
          let e = cloneEnv(cr.env);
          if (stmt.names.length === 2) { e = bindPattern({ k: 'var', name: stmt.names[0] }, k, e, ctx, false); if (!e) continue; }
          e = bindPattern({ k: 'var', name: stmt.names[stmt.names.length - 1] }, v, e, ctx, false);
          if (e) yield e;
        }
      }
      return;
    }
    case 'every': {
      for (const cr of evalExpr(stmt.coll, env, ctx)) {
        let pairs; try { pairs = entriesOf(cr.v); } catch { continue; }
        let ok = true;
        for (const [k, v] of pairs) {
          let e = cloneEnv(cr.env);
          if (stmt.names.length === 2) e.set(stmt.names[0], k);
          e.set(stmt.names[stmt.names.length - 1], v);
          let sat = false;
          for (const _ of evalBody(stmt.body, e, ctx)) { sat = true; break; }
          if (!sat) { ok = false; break; }
        }
        if (ok) yield cr.env;
      }
      return;
    }
    case 'with': {
      const saved = { input: ctx.input, dataDoc: ctx.dataDoc };
      try {
        for (const m of stmt.mods) {
          const val = firstValue(m.value, env, ctx);
          const path = refPath(m.target);
          if (path[0] === 'input') ctx.input = setPath(saved.input, path.slice(1), val);
          else if (path[0] === 'data') ctx.dataDoc = setPath(saved.dataDoc, path.slice(1), val);
        }
        for (const r of evalExpr(stmt.expr, env, ctx)) if (truthy(r.v)) yield r.env;
      } catch (err) { if (!(err instanceof Undef)) throw err; }
      finally { ctx.input = saved.input; ctx.dataDoc = saved.dataDoc; ctx.cache.clear(); }
      return;
    }
  }
}
function refPath(node) {
  if (node.k === 'var') return [node.name];
  if (node.k === 'ref') return [...refPath(node.base), ...node.steps.map(s => s.k === 'lit' ? String(s.v) : '')];
  return [''];
}
function setPath(doc, path, val) {
  if (!path.length) return val;
  const base = isObj(doc) ? { ...doc } : {};
  base[path[0]] = setPath(base[path[0]], path.slice(1), val);
  return base;
}

function evalRule(name, ctx) {
  if (ctx.cache.has(name)) { const c = ctx.cache.get(name); if (c === UNDEF) undef(); return c; }
  if (ctx.active.has(name)) undef(); // recursion guard
  ctx.active.add(name);
  try {
    const defs = ctx.rules.get(name) || [];
    const kind = defs.find(d => !d.isDefault)?.kind || 'complete';
    let value = UNDEF;
    if (kind === 'set') {
      const out = [];
      for (const d of defs) {
        if (d.isDefault) continue;
        for (const e of evalBody(d.body, new Map(), ctx)) {
          try { out.push(firstValue(d.key && d.value === null ? d.key : d.value, e, ctx)); }
          catch (err) { if (!(err instanceof Undef)) throw err; }
        }
      }
      value = new Set(out);
    } else if (kind === 'object') {
      const out = {}; let any = false;
      for (const d of defs) {
        if (d.isDefault) continue;
        for (const e of evalBody(d.body, new Map(), ctx)) {
          try { out[String(firstValue(d.key, e, ctx))] = firstValue(d.value, e, ctx); any = true; }
          catch (err) { if (!(err instanceof Undef)) throw err; }
        }
      }
      value = any ? out : UNDEF;
    } else {
      outer: for (const d of defs) {
        if (d.isDefault) continue;
        for (const e of evalBody(d.body, new Map(), ctx)) {
          try { value = firstValue(d.value, e, ctx); break outer; }
          catch (err) { if (!(err instanceof Undef)) throw err; }
        }
        for (const el of d.elses) {
          for (const e of evalBody(el.body, new Map(), ctx)) {
            try { value = el.value ? firstValue(el.value, e, ctx) : true; break outer; }
            catch (err) { if (!(err instanceof Undef)) throw err; }
          }
        }
      }
      if (value === UNDEF) {
        const dflt = defs.find(d => d.isDefault);
        if (dflt) { try { value = firstValue(dflt.value, new Map(), ctx); } catch { value = UNDEF; } }
      }
    }
    ctx.cache.set(name, value);
    if (value === UNDEF) undef();
    return value;
  } finally { ctx.active.delete(name); }
}

function* evalCall(node, env, ctx) {
  const path = refPath(node.fn).join('.');
  // user function?
  const fname = node.fn.k === 'var' ? node.fn.name : null;
  let argStates = [{ v: [], env }];
  for (const a of node.args) {
    const next = [];
    for (const s of argStates) for (const r of evalExpr(a, s.env, ctx)) next.push({ v: [...s.v, r.v], env: r.env });
    argStates = next; if (!argStates.length) return;
  }
  for (const s of argStates) {
    try {
      let v;
      if (fname && ctx.functions.has(fname)) v = callUserFunction(fname, s.v, ctx);
      else v = callBuiltin(path, s.v, ctx);
      yield { v, env: s.env };
    } catch (err) { if (!(err instanceof Undef)) throw err; }
  }
}
function callUserFunction(name, args, ctx) {
  for (const d of ctx.functions.get(name)) {
    const env = new Map();
    d.args.forEach((a, i) => env.set(a, args[i]));
    for (const e of evalBody(d.body, env, ctx)) {
      try { return firstValue(d.value ?? { k: 'lit', v: true }, e, ctx); }
      catch (err) { if (!(err instanceof Undef)) throw err; }
    }
    for (const el of d.elses) {
      for (const e of evalBody(el.body, new Map(env), ctx)) {
        try { return el.value ? firstValue(el.value, e, ctx) : true; }
        catch (err) { if (!(err instanceof Undef)) throw err; }
      }
    }
  }
  return undef();
}

// ---------- builtins ----------
const arrOf = v => Array.isArray(v) ? v : isSet(v) ? [...v] : undef();
function callBuiltin(name, a, ctx) {
  const [x, y, z] = a;
  switch (name) {
    case 'count': return Array.isArray(x) || isSet(x) ? (x.length ?? x.size) : isObj(x) ? Object.keys(x).length : typeof x === 'string' ? [...x].length : undef();
    case 'sum': return arrOf(x).reduce((s, n) => s + n, 0);
    case 'product': return arrOf(x).reduce((s, n) => s * n, 1);
    case 'max': { const r = arrOf(x); return r.length ? r.reduce((m, n) => cmp(n, m) > 0 ? n : m) : undef(); }
    case 'min': { const r = arrOf(x); return r.length ? r.reduce((m, n) => cmp(n, m) < 0 ? n : m) : undef(); }
    case 'sort': return [...arrOf(x)].sort(cmp);
    case 'sort_by': return [...arrOf(x)].sort((p, q) => cmp(p?.[y], q?.[y]));
    case 'abs': return Math.abs(x);
    case 'ceil': return Math.ceil(x);
    case 'floor': return Math.floor(x);
    case 'round': return Math.round(x);
    case 'numbers.range': { const out = []; const step = x <= y ? 1 : -1; for (let i = x; step > 0 ? i <= y : i >= y; i += step) out.push(i); return out; }
    case 'numbers.range_step': { const out = []; if (z === 0) return undef(); for (let i = x; z > 0 ? i <= y : i >= y; i += z) out.push(i); return out; }
    case 'rand.intn': return Math.floor(Math.random() * y);
    case 'concat': return arrOf(y).join(x);
    case 'join': return arrOf(y).join(x);
    case 'split': return String(y).split(x);
    case 'lower': return String(x).toLowerCase();
    case 'upper': return String(x).toUpperCase();
    case 'contains': return String(x).includes(y);
    case 'startswith': return String(x).startsWith(y);
    case 'endswith': return String(x).endsWith(y);
    case 'trim': return String(x).split(y).join('').trim() === String(x).trim() && y === ' ' ? String(x).trim() : trimChars(String(x), y);
    case 'trim_prefix': return String(x).startsWith(y) ? String(x).slice(y.length) : String(x);
    case 'trim_suffix': return String(x).endsWith(y) ? String(x).slice(0, -y.length) : String(x);
    case 'trim_left': return trimChars(String(x), y, true, false);
    case 'trim_right': return trimChars(String(x), y, false, true);
    case 'replace': return String(x).split(y).join(z);
    case 'strings.replace_n': { let s = String(y); for (const [k, v] of Object.entries(x)) s = s.split(k).join(v); return s; }
    case 'indexof': return String(x).indexOf(y);
    case 'indexof_n': { const out = []; let i = -1; while ((i = String(x).indexOf(y, i + 1)) >= 0) out.push(i); return out; }
    case 'substring': return y < 0 ? String(x).slice(z < 0 ? 0 : z) : z < 0 ? String(x).slice(y) : String(x).slice(y, y + z);
    case 'strings.reverse': return [...String(x)].reverse().join('');
    case 'reverse': return [...arrOf(x)].reverse();
    case 'array.concat': return [...arrOf(x), ...arrOf(y)];
    case 'array.reverse': return [...arrOf(x)].reverse();
    case 'array.slice': return arrOf(x).slice(y, z);
    case 'format_int': return Number(x).toString(y);
    case 'sprintf': return sprintf(x, arrOf(y));
    case 'to_number': { const n = Number(x); return Number.isNaN(n) ? undef() : n; }
    case 'type_name': return x === null ? 'null' : Array.isArray(x) ? 'array' : isSet(x) ? 'set' : typeof x === 'object' ? 'object' : typeof x;
    case 'is_number': return typeof x === 'number';
    case 'is_string': return typeof x === 'string';
    case 'is_boolean': return typeof x === 'boolean';
    case 'is_array': return Array.isArray(x);
    case 'is_set': return isSet(x);
    case 'is_object': return isObj(x);
    case 'is_null': return x === null;
    case 'object.get': { try { return getMember(x, y); } catch { return z; } }
    case 'object.keys': return new Set(Object.keys(x));
    case 'keys': return new Set(entriesOf(x).map(([k]) => k));
    case 'values': return new Set(entriesOf(x).map(([, v]) => v));
    case 'object.remove': { const o = { ...x }; for (const k of arrOf(y)) delete o[k]; return o; }
    case 'object.union': return deepUnion(x, y);
    case 'object.union_n': return arrOf(x).reduce((acc, o) => deepUnion(acc, o), {});
    case 'object.filter': { const o = {}; for (const k of arrOf(y)) if (k in x) o[k] = x[k]; return o; }
    case 'json.marshal': return JSON.stringify(toJSONable(x));
    case 'json.unmarshal': try { return JSON.parse(x); } catch { return undef(); }
    case 'json.is_valid': try { JSON.parse(x); return true; } catch { return false; }
    case 'json.filter': return x;
    case 'json.remove': { const o = JSON.parse(JSON.stringify(toJSONable(x))); for (const p of arrOf(y)) deletePath(o, arrOf(p)); return o; }
    case 'base64.encode': return Buffer.from(String(x)).toString('base64');
    case 'base64.decode': return Buffer.from(String(x), 'base64').toString('utf8');
    case 'base64url.encode': return Buffer.from(String(x)).toString('base64url');
    case 'base64url.decode': return Buffer.from(String(x), 'base64url').toString('utf8');
    case 'urlquery.encode': return encodeURIComponent(x);
    case 'urlquery.decode': return decodeURIComponent(x);
    case 'regex.match': case 're_match': return new RegExp(x).test(y);
    case 'regex.split': return String(y).split(new RegExp(x));
    case 'regex.replace': return String(x).replace(new RegExp(y, 'g'), z);
    case 'regex.find_all_string_submatch_n': return [...String(y).matchAll(new RegExp(x, 'g'))].slice(0, z < 0 ? undefined : z).map(m => [...m]);
    case 'glob.match': return globMatch(x, arrOf(y), z);
    case 'any': return arrOf(x).some(truthy);
    case 'all': return arrOf(x).every(truthy);
    case 'set_diff': return new Set([...arrOf(x)].filter(v => !arrOf(y).some(w => eq(v, w))));
    case 'intersection': { const sets = arrOf(x).map(s => arrOf(s)); return new Set(sets.length ? sets[0].filter(v => sets.every(s => s.some(w => eq(v, w)))) : []); }
    case 'union': { const out = []; for (const s of arrOf(x)) out.push(...arrOf(s)); return new Set(out); }
    case 'cast_set': return new Set(arrOf(x));
    case 'cast_array': return [...arrOf(x)].sort(cmp);
    case 'walk': { const out = []; walkVal(x, [], out); return new Set(out); }
    case 'graph.reachable': { const seen = new Set(); const stack = [...arrOf(y)]; while (stack.length) { const n = stack.pop(); const kk = keyOf(n); if (seen.has(kk)) continue; seen.add(kk); for (const m of arrOf(getMemberSafe(x, n) ?? [])) stack.push(m); } return new Set([...seen].map(s => JSON.parse(s.startsWith('{') || s.startsWith('[') ? s : s))); }
    case 'time.now_ns': return Date.now() * 1e6;
    case 'time.parse_rfc3339_ns': { const t = Date.parse(x); return Number.isNaN(t) ? undef() : t * 1e6; }
    case 'time.date': { const d = new Date(x / 1e6); return [d.getUTCFullYear(), d.getUTCMonth() + 1, d.getUTCDate()]; }
    case 'time.clock': { const d = new Date(x / 1e6); return [d.getUTCHours(), d.getUTCMinutes(), d.getUTCSeconds()]; }
    case 'time.weekday': return ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'][new Date(x / 1e6).getUTCDay()];
    case 'uuid.rfc4122': return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, c => { const r = Math.random() * 16 | 0; return (c === 'x' ? r : (r & 0x3 | 0x8)).toString(16); });
    case 'bits.or': return x | y;
    case 'bits.and': return x & y;
    case 'bits.negate': return ~x;
    case 'bits.xor': return x ^ y;
    case 'bits.lsh': return x << y;
    case 'bits.rsh': return x >> y;
    case 'net.cidr_contains': return cidrContains(x, y);
    case 'net.cidr_intersects': return cidrContains(x, String(y).split('/')[0]) || cidrContains(y, String(x).split('/')[0]);
    case 'semver.is_valid': return /^\d+\.\d+\.\d+/.test(String(x).replace(/^v/, ''));
    case 'units.parse_bytes': { const m = /^([\d.]+)\s*([KMGT]?i?B?)$/i.exec(String(x).trim()); if (!m) return undef(); const mult = { '': 1, K: 1e3, M: 1e6, G: 1e9, T: 1e12, KI: 1024, MI: 1024 ** 2, GI: 1024 ** 3, TI: 1024 ** 4 }[m[2].toUpperCase().replace(/B$/, '')] ?? 1; return Math.round(parseFloat(m[1]) * mult); }
    case 'trace': case 'print': return true;
    case 'opa.runtime': return {};
    case 'rego.metadata.rule': case 'rego.metadata.chain': return {};
    case 'object.get': return z;
    default: return undef();
  }
}
function getMemberSafe(v, k) { try { return getMember(v, k); } catch { return undefined; } }
function trimChars(s, chars, left = true, right = true) {
  const set = new Set([...String(chars)]);
  let a = 0, b = s.length;
  if (left) while (a < b && set.has(s[a])) a++;
  if (right) while (b > a && set.has(s[b - 1])) b--;
  return s.slice(a, b);
}
function deepUnion(a, b) {
  if (isObj(a) && isObj(b)) { const o = { ...a }; for (const k of Object.keys(b)) o[k] = k in o ? deepUnion(o[k], b[k]) : b[k]; return o; }
  return b;
}
function deletePath(o, path) { if (!path.length) return; let cur = o; for (let i = 0; i < path.length - 1; i++) { cur = cur?.[path[i]]; if (!cur) return; } delete cur[path[path.length - 1]]; }
function walkVal(v, path, out) {
  out.push([path, v]);
  for (const [k, val] of (Array.isArray(v) || isObj(v) ? entriesOf(v) : [])) walkVal(val, [...path, k], out);
}
function globMatch(pattern, delimiters, str) {
  let re = '^';
  for (const c of String(pattern)) {
    if (c === '*') re += delimiters.length ? '[^' + delimiters.map(d => '\\' + d).join('') + ']*' : '.*';
    else if (c === '?') re += '.';
    else re += c.replace(/[.+^${}()|[\]\\]/g, '\\$&');
  }
  return new RegExp(re + '$').test(String(str));
}
function cidrContains(cidr, ip) {
  const [base, bitsStr] = String(cidr).split('/');
  const bits = bitsStr === undefined ? 32 : Number(bitsStr);
  const toInt = s => String(s).split('.').reduce((n, p) => (n << 8) + Number(p), 0) >>> 0;
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  return (toInt(base) & mask) === (toInt(String(ip).split('/')[0]) & mask);
}
function sprintf(fmt, args) {
  let i = 0;
  return String(fmt).replace(/%([-+0-9.]*)([sdvq%])/g, (m, flags, verb) => {
    if (verb === '%') return '%';
    const v = args[i++];
    if (verb === 'd') return String(Math.trunc(Number(v)));
    if (verb === 'q') return JSON.stringify(String(v));
    if (verb === 'v') return typeof v === 'string' ? v : JSON.stringify(toJSONable(v));
    return String(v);
  });
}

// ---------- entry point ----------
export function evaluateRego(policy, input, data) {
  try {
    const prog = new Parser(lex(String(policy))).parseProgram();
    const rules = new Map(), functions = new Map();
    for (const r of prog.rules) {
      const map = r.kind === 'function' ? functions : rules;
      if (!map.has(r.name)) map.set(r.name, []);
      map.get(r.name).push(r);
    }
    const ctx = {
      package: prog.package, rules, functions,
      input: input ?? null, dataDoc: data ?? {},
      cache: new Map(), active: new Set(),
    };
    if (!rules.has('result')) return null;
    return toJSONable(evalRule('result', ctx));
  } catch (err) {
    if (err instanceof Undef) return null;
    return null;
  }
}
export default evaluateRego;
