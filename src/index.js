// Fikad (ፍቃድ — "permission") — the trust runtime for AI agents.
//
// Security model in one paragraph: an agent may only perform actions a
// policy explicitly allows (default-deny, deny wins). Sensitive actions
// require a human approval that is cryptographically bound to the exact
// action the human was shown; changing anything after approval, replaying
// an approval, or letting it expire all fail closed. Every decision is
// written to a tamper-evident, hash-chained audit log. Actions taken while
// offline are queued and deduplicated by idempotency key. Secrets are
// redacted before they can reach summaries, logs, or approval screens.
//
// Zero runtime dependencies. Node.js >= 18 and modern browsers.

/* ------------------------------------------------------------------ *
 * SHA-256 (pure JS, synchronous, identical results everywhere).
 * A weak fallback hash would silently break every guarantee below,
 * so there is none: this is real SHA-256 in every environment.
 * ------------------------------------------------------------------ */
const K256 = [
  0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
  0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
  0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
  0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
  0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
  0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
  0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
  0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2,
];
const rotr = (x, n) => (x >>> n) | (x << (32 - n));

export function sha256Bytes(input) {
  const bytes = typeof input === "string" ? new TextEncoder().encode(input) : input;
  const bitLen = bytes.length * 8;
  const padded = new Uint8Array((((bytes.length + 9 + 63) >> 6) << 6));
  padded.set(bytes);
  padded[bytes.length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(padded.length - 4, bitLen >>> 0);
  view.setUint32(padded.length - 8, Math.floor(bitLen / 2 ** 32));
  let h = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
  const w = new Uint32Array(64);
  for (let block = 0; block < padded.length; block += 64) {
    for (let i = 0; i < 16; i++) w[i] = view.getUint32(block + i * 4);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i-15],7) ^ rotr(w[i-15],18) ^ (w[i-15] >>> 3);
      const s1 = rotr(w[i-2],17) ^ rotr(w[i-2],19) ^ (w[i-2] >>> 10);
      w[i] = (w[i-16] + s0 + w[i-7] + s1) | 0;
    }
    let [a,b,c,d,e,f,g,hh] = h;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e,6) ^ rotr(e,11) ^ rotr(e,25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (hh + S1 + ch + K256[i] + w[i]) | 0;
      const S0 = rotr(a,2) ^ rotr(a,13) ^ rotr(a,22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) | 0;
      hh=g; g=f; f=e; e=(d+t1)|0; d=c; c=b; b=a; a=(t1+t2)|0;
    }
    h = h.map((v, i) => (v + [a,b,c,d,e,f,g,hh][i]) | 0);
  }
  const out = new Uint8Array(32);
  const ov = new DataView(out.buffer);
  h.forEach((v, i) => ov.setUint32(i * 4, v >>> 0));
  return out;
}
const toHex = (bytes) => [...bytes].map(b => b.toString(16).padStart(2, "0")).join("");
export const sha256 = (input) => toHex(sha256Bytes(input));
export const hash = sha256; // backwards-compatible alias

export function hmacSha256(key, message) {
  let k = typeof key === "string" ? new TextEncoder().encode(key) : key;
  if (k.length > 64) k = sha256Bytes(k);
  const block = new Uint8Array(64); block.set(k);
  const ipad = block.map(b => b ^ 0x36), opad = block.map(b => b ^ 0x5c);
  const msg = typeof message === "string" ? new TextEncoder().encode(message) : message;
  const inner = new Uint8Array(64 + msg.length); inner.set(ipad); inner.set(msg, 64);
  const outer = new Uint8Array(64 + 32); outer.set(opad); outer.set(sha256Bytes(inner), 64);
  return toHex(sha256Bytes(outer));
}

/** Constant-time string comparison (for tokens and signatures). */
export function timingSafeEqual(a, b) {
  const x = String(a), y = String(b);
  let diff = x.length ^ y.length;
  const len = Math.max(x.length, y.length);
  for (let i = 0; i < len; i++) diff |= (x.charCodeAt(i) || 0) ^ (y.charCodeAt(i) || 0);
  return diff === 0;
}

// Node 18 does not expose WebCrypto globally without a flag, so fall back
// to node:crypto there. Browsers and Node >= 19 use WebCrypto. If neither
// exists we refuse to mint IDs rather than use a weak random source.
let nodeRandomBytes = null;
try { ({ randomBytes: nodeRandomBytes } = await import("node:crypto")); } catch { /* browser */ }

function randomId(prefix, bytes = 16) {
  const c = globalThis.crypto;
  if (c?.getRandomValues) {
    const buf = new Uint8Array(bytes); c.getRandomValues(buf);
    return prefix + toHex(buf);
  }
  if (nodeRandomBytes) return prefix + toHex(nodeRandomBytes(bytes));
  throw new Error("Fikad: secure random source unavailable — refusing to mint IDs");
}

/* ------------------------------------------------------------------ *
 * Action validation & canonical form.
 * Only JSON-safe plain data may be approved or executed. Anything else
 * (functions, NaN, Infinity, class instances, circular graphs,
 * __proto__ keys, oversized payloads) is rejected before policy runs,
 * so what the human approves is exactly what can execute.
 * ------------------------------------------------------------------ */
export class FikadError extends Error {
  constructor(code, message) { super(message); this.name = "FikadError"; this.code = code; }
}
const ACTION_TYPE = /^[a-z][a-z0-9_-]*(\.[a-z][a-z0-9_-]*)*$/;
const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const LIMITS = { depth: 20, nodes: 10_000, string: 100_000, key: 200 };

function assertJsonSafe(value, depth, state, seen) {
  if (++state.nodes > LIMITS.nodes) throw new FikadError("too_large", "action exceeds node limit");
  if (depth > LIMITS.depth) throw new FikadError("too_deep", "action exceeds depth limit");
  if (value === null || typeof value === "boolean") return;
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new FikadError("invalid_number", "numbers must be finite (no NaN/Infinity)");
    return;
  }
  if (typeof value === "string") {
    if (value.length > LIMITS.string) throw new FikadError("too_large", "string exceeds size limit");
    return;
  }
  if (Array.isArray(value)) {
    if (seen.has(value)) throw new FikadError("circular", "circular structures are not allowed");
    seen.add(value);
    for (const item of value) assertJsonSafe(item, depth + 1, state, seen);
    seen.delete(value);
    return;
  }
  if (typeof value === "object") {
    const proto = Object.getPrototypeOf(value);
    if (proto !== Object.prototype && proto !== null)
      throw new FikadError("invalid_object", "only plain objects are allowed in actions");
    if (seen.has(value)) throw new FikadError("circular", "circular structures are not allowed");
    seen.add(value);
    for (const [k, v] of Object.entries(value)) {
      if (FORBIDDEN_KEYS.has(k)) throw new FikadError("forbidden_key", `key "${k}" is not allowed`);
      if (k.length > LIMITS.key) throw new FikadError("too_large", "key exceeds size limit");
      assertJsonSafe(v, depth + 1, state, seen);
    }
    seen.delete(value);
    return;
  }
  throw new FikadError("invalid_value", `value of type ${typeof value} is not allowed in actions`);
}

export function validateAction(action) {
  if (!action || typeof action !== "object" || Array.isArray(action))
    throw new FikadError("invalid_action", "action must be a plain object");
  assertJsonSafe(action, 0, { nodes: 0 }, new Set());
  if (typeof action.type !== "string" || !ACTION_TYPE.test(action.type))
    throw new FikadError("invalid_type", 'action.type must look like "message.send"');
  if ("amount" in action) {
    if (typeof action.amount !== "number" || !Number.isFinite(action.amount) || action.amount < 0)
      throw new FikadError("invalid_amount", "amount must be a finite number >= 0");
  }
  if ("currency" in action && !/^[A-Z]{3}$/.test(action.currency))
    throw new FikadError("invalid_currency", "currency must be a 3-letter uppercase code");
  return action;
}

/** Stable canonical JSON: sorted keys, NFC strings, -0 folded to 0. */
export function canonical(value) {
  assertJsonSafe(value, 0, { nodes: 0 }, new Set());
  const enc = (v) => {
    if (v === null || typeof v === "boolean") return JSON.stringify(v);
    if (typeof v === "number") return JSON.stringify(v === 0 ? 0 : v);
    if (typeof v === "string") return JSON.stringify(v.normalize("NFC"));
    if (Array.isArray(v)) return "[" + v.map(enc).join(",") + "]";
    const keys = Object.keys(v).sort();
    return "{" + keys.map(k => JSON.stringify(k.normalize("NFC")) + ":" + enc(v[k])).join(",") + "}";
  };
  return enc(value);
}

export const fingerprint = (action) => sha256(canonical(validateAction(action)));

/** Deep clone (via canonical form) and freeze, so an agent cannot mutate
 *  an action after it has been evaluated, shown, or approved. */
export function freezeAction(action) {
  const clone = JSON.parse(canonical(validateAction(action)));
  const freeze = (v) => {
    if (v && typeof v === "object") { Object.values(v).forEach(freeze); Object.freeze(v); }
    return v;
  };
  return freeze(clone);
}

/* ------------------------------------------------------------------ *
 * Secret redaction — applied to summaries, audit data, and errors.
 * ------------------------------------------------------------------ */
const SECRET_PATTERNS = [
  /\b(?:sk|pk|rk|api)[-_][A-Za-z0-9_-]{16,}\b/g,
  /\bAIza[0-9A-Za-z_-]{20,}\b/g,
  /\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{16,}\b/g,
  /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
  /\bAKIA[0-9A-Z]{16}\b/g,
  /\b\d{8,10}:AA[A-Za-z0-9_-]{30,}\b/g,                 // Telegram bot tokens
  /\bBearer\s+[A-Za-z0-9._-]{12,}\b/gi,
  /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g,
  /((?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|token)\s*[:=]\s*)\S+/gi,
];
export function redact(text) {
  let out = String(text ?? "");
  for (const p of SECRET_PATTERNS)
    out = out.replace(p, (m, g1) => (g1 && m.startsWith(g1) ? g1 + "[REDACTED]" : "[REDACTED]"));
  return out;
}
const SECRET_KEY = /password|passwd|secret|token|api[_-]?key|private[_-]?key|authorization/i;
export function redactDeep(value, depth = 0) {
  if (depth > LIMITS.depth) return "[TRUNCATED]";
  if (typeof value === "string") return redact(value);
  if (Array.isArray(value)) return value.map(v => redactDeep(v, depth + 1));
  if (value && typeof value === "object") {
    const o = Object.create(null);
    for (const [k, v] of Object.entries(value)) {
      if (FORBIDDEN_KEYS.has(k)) continue;
      o[k] = SECRET_KEY.test(k) ? "[REDACTED]" : redactDeep(v, depth + 1);
    }
    return o;
  }
  return value;
}

/* ------------------------------------------------------------------ *
 * Language detection for low-resource contexts.
 * Ge'ez script, Latin-script Amharic, and English today; the interface
 * is language-tag based so more languages slot in without API changes.
 * ------------------------------------------------------------------ */
const LATIN_AMHARIC = new Set(("selam selamno endemenesh endemenesh endehonsh ameseginalehu " +
  "betam eshi ayi wendime ehitie zare nege ahun min new endet dena tiru yihonal " +
  "alfeligim ifeligalehu mech alchalkum gebtoal gebtalehu yikirta chigir " +
  "minalbat beka hulunem ande hulet sost arat amist sidist sebat simint").split(" "));
export function detectLanguage(text) {
  const s = String(text ?? "");
  const geez = (s.match(/[\u1200-\u137F]/g) || []).length;
  const latin = (s.match(/[A-Za-z]/g) || []).length;
  if (geez > 0 && geez >= latin * 0.3)
    return { lang: "am", script: "geez", confidence: Math.min(1, geez / Math.max(1, geez + latin) + 0.3) };
  const words = s.toLowerCase().replace(/[^a-z\s]/g, " ").split(/\s+/).filter(Boolean);
  const hits = words.filter(w => LATIN_AMHARIC.has(w)).length;
  if (words.length && hits / words.length >= 0.25)
    return { lang: "am", script: "latin", confidence: hits / words.length };
  if (latin > 0) return { lang: "en", script: "latin", confidence: 0.6 };
  return { lang: "unknown", script: "none", confidence: 0 };
}

/* ------------------------------------------------------------------ *
 * Tamper-evident audit log (hash chain + optional HMAC checkpoints).
 * Rewriting any entry breaks the chain; with a signing key, even a
 * fully recomputed chain cannot forge a checkpoint.
 * ------------------------------------------------------------------ */
export class AuditLog {
  constructor({ signingKey = null } = {}) {
    this.entries = []; this.lastHash = "GENESIS"; this.signingKey = signingKey;
  }
  record(type, data = {}) {
    const entry = {
      seq: this.entries.length + 1,
      at: new Date().toISOString(),
      type: String(type).slice(0, 100),
      data: redactDeep(data),
      prev: this.lastHash,
    };
    entry.hash = sha256(canonical({ seq: entry.seq, at: entry.at, type: entry.type, data: entry.data, prev: entry.prev }));
    this.lastHash = entry.hash;
    this.entries.push(entry);
    return entry;
  }
  checkpoint() {
    if (!this.signingKey) throw new FikadError("no_signing_key", "AuditLog was created without a signingKey");
    const seq = this.entries.length;
    return { seq, hash: this.lastHash, signature: hmacSha256(this.signingKey, `fikad-audit:${seq}:${this.lastHash}`) };
  }
  verify(checkpoint = null) {
    let prev = "GENESIS";
    for (const e of this.entries) {
      if (e.prev !== prev) return { ok: false, atSeq: e.seq, reason: "broken chain" };
      const h = sha256(canonical({ seq: e.seq, at: e.at, type: e.type, data: e.data, prev: e.prev }));
      if (!timingSafeEqual(h, e.hash)) return { ok: false, atSeq: e.seq, reason: "tampered entry" };
      prev = e.hash;
    }
    if (checkpoint) {
      if (!this.signingKey) return { ok: false, reason: "checkpoint given but no signing key configured" };
      const expected = hmacSha256(this.signingKey, `fikad-audit:${checkpoint.seq}:${checkpoint.hash}`);
      if (!timingSafeEqual(expected, checkpoint.signature))
        return { ok: false, reason: "invalid checkpoint signature" };
      if (checkpoint.seq > this.entries.length)
        return { ok: false, reason: "checkpoint is ahead of the log (entries missing)" };
      const atCheckpoint = checkpoint.seq === 0 ? "GENESIS" : this.entries[checkpoint.seq - 1]?.hash;
      if (atCheckpoint !== checkpoint.hash)
        return { ok: false, reason: "log does not match checkpoint (history rewritten)" };
    }
    return { ok: true, entries: this.entries.length };
  }
}

/* ------------------------------------------------------------------ *
 * Policy engine. Default-deny; deny wins over approve wins over allow,
 * regardless of rule order, so a broad allow can never shadow a deny.
 * Amount/currency guards fail closed: missing amount, wrong currency,
 * or amount over the auto-limit all escalate to human approval.
 * ------------------------------------------------------------------ */
const DECISIONS = new Set(["allow", "deny", "approve"]);
function validateRule(rule, i) {
  if (!rule || typeof rule !== "object") throw new FikadError("invalid_rule", `rule ${i} must be an object`);
  if (typeof rule.action !== "string" || !(rule.action === "*" || ACTION_TYPE.test(rule.action.replace(/\.\*$/, ""))))
    throw new FikadError("invalid_rule", `rule ${i}: action must be "*", "message.send" or "message.*"`);
  if (!DECISIONS.has(rule.decision)) throw new FikadError("invalid_rule", `rule ${i}: decision must be allow|deny|approve`);
  if (rule.maxAmount != null && (typeof rule.maxAmount !== "number" || !Number.isFinite(rule.maxAmount) || rule.maxAmount < 0))
    throw new FikadError("invalid_rule", `rule ${i}: maxAmount must be a finite number >= 0`);
  if (rule.currency != null && !/^[A-Z]{3}$/.test(rule.currency))
    throw new FikadError("invalid_rule", `rule ${i}: currency must be a 3-letter uppercase code`);
  return Object.freeze({ ...rule });
}
const matches = (pattern, type) =>
  pattern === "*" || pattern === type || (pattern.endsWith(".*") && type.startsWith(pattern.slice(0, -1)));

export class Policy {
  constructor(rules = []) {
    if (!Array.isArray(rules)) throw new FikadError("invalid_rule", "rules must be an array");
    this.rules = rules.map(validateRule);
  }
  evaluate(action) {
    validateAction(action);
    const matched = this.rules.filter(r => matches(r.action, action.type));
    const deny = matched.find(r => r.decision === "deny");
    if (deny) return { decision: "deny", rule: deny, reason: `denied by rule ${deny.action}` };
    const approve = matched.find(r => r.decision === "approve");
    if (approve) return { decision: "approve", rule: approve, reason: `approval required by rule ${approve.action}` };
    const allow = matched.find(r => r.decision === "allow");
    if (!allow) return { decision: "deny", rule: null, reason: "default-deny: no rule allows this action" };
    if (allow.maxAmount != null) {
      if (typeof action.amount !== "number")
        return { decision: "approve", rule: allow, reason: "amount missing for a capped action — approval required" };
      if (action.amount > allow.maxAmount)
        return { decision: "approve", rule: allow, reason: `amount ${action.amount} exceeds auto-limit ${allow.maxAmount}` };
    }
    if (allow.currency != null && action.currency !== allow.currency)
      return { decision: "approve", rule: allow, reason: `currency ${action.currency ?? "(none)"} != rule currency ${allow.currency}` };
    return { decision: "allow", rule: allow, reason: `allowed by rule ${allow.action}` };
  }
}

/* ------------------------------------------------------------------ *
 * Approvals. Bound to the exact action shown, single-use, expiring,
 * optionally restricted to named approvers, and optionally carrying an
 * HMAC decision token so chat callbacks cannot be forged or transplanted
 * onto a different approval.
 * ------------------------------------------------------------------ */
export class Approvals {
  constructor({ audit = null, ttlMs = 10 * 60 * 1000, approvers = null, signingKey = null, maxPending = 1000 } = {}) {
    if (!(ttlMs > 0)) throw new FikadError("invalid_option", "ttlMs must be positive");
    this.audit = audit; this.ttlMs = ttlMs; this.signingKey = signingKey;
    this.approvers = approvers ? new Set(approvers.map(String)) : null;
    this.maxPending = maxPending; this.pending = new Map();
  }
  #prune() {
    const now = Date.now();
    for (const [id, rec] of this.pending)
      if (rec.status === "pending" && now > rec.expiresAt) rec.status = "expired";
    // Bound memory: drop oldest finished records first.
    if (this.pending.size > this.maxPending) {
      for (const [id, rec] of this.pending) {
        if (this.pending.size <= this.maxPending) break;
        if (rec.status !== "pending" && rec.status !== "approved") this.pending.delete(id);
      }
    }
  }
  request(action, summary) {
    const frozen = freezeAction(action);
    this.#prune();
    const active = [...this.pending.values()].filter(r => r.status === "pending").length;
    if (active >= this.maxPending) throw new FikadError("too_many_pending", "too many pending approvals");
    const rec = {
      id: randomId("apr_", 12), // 96-bit random ID
      action: frozen,
      summary: redact(String(summary || frozen.type)).slice(0, 500),
      fingerprint: fingerprint(frozen),
      status: "pending",
      createdAt: new Date().toISOString(),
      expiresAt: Date.now() + this.ttlMs,
    };
    if (this.signingKey) rec.decisionToken = this.#token(rec);
    this.pending.set(rec.id, rec);
    this.audit?.record("approval.requested", { id: rec.id, type: frozen.type, summary: rec.summary });
    return rec;
  }
  #token(rec) {
    return hmacSha256(this.signingKey, `fikad-approval:${rec.id}:${rec.fingerprint}:${rec.expiresAt}`);
  }
  verifyToken(id, token) {
    const rec = this.pending.get(id);
    if (!rec || !this.signingKey || typeof token !== "string") return false;
    return timingSafeEqual(this.#token(rec), token);
  }
  decide(id, approved, by = "owner") {
    const rec = this.pending.get(id);
    if (!rec) return { ok: false, reason: "unknown approval" };
    if (this.approvers && !this.approvers.has(String(by))) {
      this.audit?.record("approval.unauthorized", { id, by: String(by) });
      return { ok: false, reason: "approver is not authorized" };
    }
    if (rec.status !== "pending") return { ok: false, reason: `already ${rec.status}` };
    if (Date.now() > rec.expiresAt) { rec.status = "expired"; return { ok: false, reason: "expired" }; }
    rec.status = approved ? "approved" : "rejected";
    rec.decidedBy = String(by); rec.decidedAt = new Date().toISOString();
    this.audit?.record(approved ? "approval.granted" : "approval.rejected", { id, by: rec.decidedBy });
    return { ok: true, rec };
  }
  cancel(id, reason = "cancelled") {
    const rec = this.pending.get(id);
    if (rec && rec.status === "pending") { rec.status = "cancelled"; this.audit?.record("approval.cancelled", { id, reason }); }
    return { ok: !!rec };
  }
  get(id) { return this.pending.get(id) ?? null; }
  /** Consume an approval. The action presented must be exactly the one
   *  the human approved. Consumption happens before execution, so a
   *  crash or executor failure can never cause a silent re-run: the
   *  human must approve again. */
  consume(id, action) {
    const rec = this.pending.get(id);
    if (!rec) return { ok: false, reason: "unknown approval" };
    if (rec.status !== "approved") return { ok: false, reason: `not approved (${rec.status})` };
    if (Date.now() > rec.expiresAt) { rec.status = "expired"; return { ok: false, reason: "expired" }; }
    let presented;
    try { presented = fingerprint(action); }
    catch { return { ok: false, reason: "presented action is invalid" }; }
    if (!timingSafeEqual(presented, rec.fingerprint))
      return { ok: false, reason: "action changed after approval — refused" };
    rec.status = "used";
    this.audit?.record("approval.used", { id, type: rec.action.type });
    return { ok: true, rec };
  }
}

/* ------------------------------------------------------------------ *
 * Offline outbox. FIFO, deduplicated by idempotency key, restart-safe
 * via snapshot/restore, and safe against concurrent flushes.
 *
 * Honest semantics: delivery is at-least-once with deduplication. True
 * exactly-once across a network is impossible if the executor performs
 * an external side effect and then crashes before reporting success —
 * so the executor receives the idempotency key and must pass it to the
 * downstream system (payment APIs, message APIs) to dedupe there.
 * ------------------------------------------------------------------ */
export class Outbox {
  constructor({ audit = null, maxQueue = 10_000 } = {}) {
    this.audit = audit; this.maxQueue = maxQueue;
    this.queue = []; this.done = new Set(); this.flushing = false;
  }
  enqueue(key, action) {
    if (typeof key !== "string" || key.length < 1 || key.length > 200)
      throw new FikadError("invalid_key", "idempotency key must be a string of 1-200 chars");
    const frozen = freezeAction(action);
    if (this.done.has(key)) return { queued: false, reason: "already executed" };
    const existing = this.queue.find(i => i.key === key);
    if (existing) return { queued: false, reason: "already queued", item: existing };
    if (this.queue.length >= this.maxQueue) throw new FikadError("queue_full", "outbox is full");
    const item = { key, action: frozen, attempts: 0, enqueuedAt: new Date().toISOString() };
    this.queue.push(item);
    this.audit?.record("outbox.enqueued", { key, type: frozen.type });
    return { queued: true, item };
  }
  async flush(executor) {
    if (typeof executor !== "function") throw new FikadError("invalid_executor", "executor must be a function");
    if (this.flushing) return { busy: true, results: [] };
    this.flushing = true;
    const results = [];
    try {
      while (this.queue.length) {
        const item = this.queue[0];
        item.attempts++;
        try {
          const value = await executor(item.action, { idempotencyKey: item.key, attempts: item.attempts });
          this.queue.shift(); this.done.add(item.key);
          this.audit?.record("outbox.executed", { key: item.key, type: item.action.type, attempts: item.attempts });
          results.push({ key: item.key, ok: true, value });
        } catch (err) {
          // Stop at first failure: order is preserved and nothing is lost.
          const message = redact(String(err?.message || err)).slice(0, 300);
          this.audit?.record("outbox.failed", { key: item.key, error: message, attempts: item.attempts });
          results.push({ key: item.key, ok: false, error: message });
          break;
        }
      }
    } finally { this.flushing = false; }
    return { busy: false, results };
  }
  snapshot() {
    return JSON.stringify({ v: 1, queue: this.queue, done: [...this.done] });
  }
  static restore(json, opts = {}) {
    let data;
    try { data = JSON.parse(json); } catch { throw new FikadError("invalid_snapshot", "snapshot is not valid JSON"); }
    if (!data || data.v !== 1 || !Array.isArray(data.queue) || !Array.isArray(data.done))
      throw new FikadError("invalid_snapshot", "snapshot has an unexpected shape");
    const outbox = new Outbox(opts);
    if (data.queue.length > outbox.maxQueue) throw new FikadError("invalid_snapshot", "snapshot queue exceeds limit");
    const keys = new Set();
    for (const item of data.queue) {
      if (!item || typeof item.key !== "string" || keys.has(item.key))
        throw new FikadError("invalid_snapshot", "snapshot contains duplicate or invalid keys");
      keys.add(item.key);
      outbox.queue.push({
        key: item.key,
        action: freezeAction(item.action),       // re-validated, never trusted
        attempts: Number.isSafeInteger(item.attempts) && item.attempts >= 0 ? item.attempts : 0,
        enqueuedAt: typeof item.enqueuedAt === "string" ? item.enqueuedAt : new Date().toISOString(),
      });
    }
    for (const key of data.done) if (typeof key === "string" && !keys.has(key)) outbox.done.add(key);
    return outbox;
  }
}

/* ------------------------------------------------------------------ *
 * The runtime: one gate every agent action must pass.
 * ------------------------------------------------------------------ */
export class Fikad {
  constructor({ rules = [], onApprovalRequest = null, ttlMs, approvers = null, signingKey = null } = {}) {
    this.audit = new AuditLog({ signingKey });
    this.policy = new Policy(rules);
    this.approvals = new Approvals({ audit: this.audit, ttlMs, approvers, signingKey });
    this.outbox = new Outbox({ audit: this.audit });
    this.onApprovalRequest = onApprovalRequest;
  }

  /**
   * Run an action through policy.
   * @returns {Promise<{status:"executed"|"denied"|"awaiting_approval"|"queued"|"execution_failed"|"approval_delivery_failed", ...}>}
   */
  async run(action, executor, { summary, idempotencyKey, online = true } = {}) {
    if (typeof executor !== "function") throw new FikadError("invalid_executor", "executor must be a function");
    const frozen = freezeAction(action);
    const verdict = this.policy.evaluate(frozen);
    this.audit.record("action.evaluated", { type: frozen.type, decision: verdict.decision, reason: verdict.reason });

    if (verdict.decision === "deny") return { status: "denied", reason: verdict.reason };

    if (verdict.decision === "approve") {
      const rec = this.approvals.request(frozen, summary);
      if (this.onApprovalRequest) {
        try { await this.onApprovalRequest(rec); }
        catch (err) {
          // Fail closed: if the human cannot be reached, nothing runs and
          // the orphan approval is cancelled rather than left dangling.
          this.approvals.cancel(rec.id, "approval delivery failed");
          const message = redact(String(err?.message || err)).slice(0, 300);
          this.audit.record("approval.delivery_failed", { id: rec.id, error: message });
          return { status: "approval_delivery_failed", approvalId: rec.id, reason: message };
        }
      }
      return { status: "awaiting_approval", approvalId: rec.id, summary: rec.summary, reason: verdict.reason };
    }

    if (!online) {
      const key = idempotencyKey || fingerprint(frozen);
      const r = this.outbox.enqueue(key, frozen);
      return { status: "queued", key, queued: r.queued, reason: r.reason };
    }
    return this.#execute(frozen, executor, null);
  }

  /** Execute an action a human has approved. Only the exact approved
   *  action can run, and only once. */
  async executeApproved(approvalId, action, executor) {
    if (typeof executor !== "function") throw new FikadError("invalid_executor", "executor must be a function");
    const gate = this.approvals.consume(approvalId, action);
    if (!gate.ok) {
      this.audit.record("action.refused", { approvalId: String(approvalId).slice(0, 64), reason: gate.reason });
      return { status: "refused", reason: gate.reason };
    }
    // Execute the stored, frozen copy — not the caller's object.
    return this.#execute(gate.rec.action, executor, approvalId);
  }

  async #execute(frozenAction, executor, approvalId) {
    try {
      const value = await executor(frozenAction);
      this.audit.record("action.executed", { type: frozenAction.type, ...(approvalId ? { approvalId } : {}) });
      return { status: "executed", value };
    } catch (err) {
      const message = redact(String(err?.message || err)).slice(0, 300);
      this.audit.record("action.execution_failed", { type: frozenAction.type, error: message });
      return { status: "execution_failed", reason: message };
    }
  }
}

export default Fikad;
