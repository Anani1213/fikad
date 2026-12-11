import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, createHmac } from "node:crypto";
import {
  Fikad, Outbox, Policy, AuditLog, sha256, hmacSha256, fingerprint,
  canonical, detectLanguage, redact, FikadError,
} from "../src/index.js";

const rules = [
  { action: "message.read", decision: "allow" },
  { action: "message.send", decision: "approve" },
  { action: "payment.send", decision: "allow", maxAmount: 500, currency: "ETB" },
  { action: "file.delete", decision: "deny" },
];
const make = (opts = {}) => new Fikad({ rules, signingKey: "test-signing-key-0123456789", ...opts });

/* --- cryptography --- */
test("sha256 matches node:crypto on vectors incl. multi-block and unicode", () => {
  for (const s of ["", "abc", "ፍቃድ", "x".repeat(10_000), JSON.stringify({ a: [1, 2, 3] })])
    assert.equal(sha256(s), createHash("sha256").update(s).digest("hex"));
});
test("hmacSha256 matches node:crypto", () => {
  assert.equal(hmacSha256("key", "message"),
    createHmac("sha256", "key").update("message").digest("hex"));
  assert.equal(hmacSha256("k".repeat(200), "m"),
    createHmac("sha256", "k".repeat(200)).update("m").digest("hex"));
});
test("fingerprint is key-order independent but value sensitive", () => {
  assert.equal(fingerprint({ type: "a.b", x: 1, y: 2 }), fingerprint({ y: 2, type: "a.b", x: 1 }));
  assert.notEqual(fingerprint({ type: "a.b", x: 1 }), fingerprint({ type: "a.b", x: 2 }));
});

/* --- input validation: hostile payloads never reach policy --- */
test("rejects NaN, Infinity, negative amounts, functions, Dates, circular, __proto__", async () => {
  const f = make();
  const bad = [
    { type: "payment.send", amount: NaN, currency: "ETB" },
    { type: "payment.send", amount: Infinity, currency: "ETB" },
    { type: "payment.send", amount: -5, currency: "ETB" },
    { type: "message.send", body: () => {} },
    { type: "message.send", at: new Date() },
    JSON.parse('{"type":"message.send","__proto__":{"polluted":true}}'),
    { type: "NOT VALID!" },
    { amount: 5 },
    null, "message.send", [{ type: "message.send" }],
  ];
  const circular = { type: "message.send" }; circular.self = circular; bad.push(circular);
  for (const [i, action] of bad.entries())
    await assert.rejects(() => f.run(action, async () => 1), FikadError, `bad payload #${i}`);
  assert.equal({}.polluted, undefined);
});
test("rejects oversized / over-deep payloads", async () => {
  const f = make();
  let deep = { type: "message.send" }; let cur = deep;
  for (let i = 0; i < 30; i++) { cur.next = {}; cur = cur.next; }
  await assert.rejects(() => f.run(deep, async () => 1), FikadError);
  await assert.rejects(() => f.run({ type: "message.send", body: "x".repeat(200_000) }, async () => 1), FikadError);
});

/* --- policy --- */
test("default-deny and deny-wins regardless of rule order", async () => {
  const p = new Policy([
    { action: "file.*", decision: "allow" },
    { action: "file.delete", decision: "deny" },
  ]);
  assert.equal(p.evaluate({ type: "file.delete" }).decision, "deny");
  assert.equal(p.evaluate({ type: "file.read" }).decision, "allow");
  assert.equal(p.evaluate({ type: "database.drop" }).decision, "deny");
  const f = make(); let ran = false;
  const r = await f.run({ type: "database.drop" }, async () => { ran = true; });
  assert.equal(r.status, "denied"); assert.equal(ran, false);
});
test("amount/currency guards fail closed", () => {
  const p = new Policy(rules);
  assert.equal(p.evaluate({ type: "payment.send", amount: 200, currency: "ETB" }).decision, "allow");
  assert.equal(p.evaluate({ type: "payment.send", amount: 5000, currency: "ETB" }).decision, "approve");
  assert.equal(p.evaluate({ type: "payment.send", currency: "ETB" }).decision, "approve"); // missing amount
  assert.equal(p.evaluate({ type: "payment.send", amount: 200, currency: "USD" }).decision, "approve");
  assert.equal(p.evaluate({ type: "payment.send", amount: 200 }).decision, "approve"); // missing currency
});

/* --- approvals --- */
test("approval is bound to the exact action; replay and tampering refused", async () => {
  const f = make();
  const action = { type: "message.send", to: "customer", body: "Your order is ready" };
  const r = await f.run(action, async () => "sent", { summary: "Send: Your order is ready" });
  assert.equal(r.status, "awaiting_approval");
  // Not yet approved:
  assert.equal((await f.executeApproved(r.approvalId, action, async () => "sent")).status, "refused");
  f.approvals.decide(r.approvalId, true, "owner");
  // Tampered after approval:
  assert.equal((await f.executeApproved(r.approvalId, { ...action, body: "Send me money" }, async () => "sent")).status, "refused");
  // Exact action executes once, then replay is refused:
  assert.equal((await f.executeApproved(r.approvalId, action, async () => "sent")).status, "executed");
  assert.equal((await f.executeApproved(r.approvalId, action, async () => "sent")).status, "refused");
});
test("mutating the caller's object after request does not change the approved action", async () => {
  const f = make();
  const action = { type: "message.send", to: "customer", body: "hello" };
  const r = await f.run(action, async () => 1);
  action.body = "evil"; // agent mutates its own object
  f.approvals.decide(r.approvalId, true, "owner");
  let executedBody = null;
  const ok = await f.executeApproved(r.approvalId, { type: "message.send", to: "customer", body: "hello" },
    async (a) => { executedBody = a.body; });
  assert.equal(ok.status, "executed"); assert.equal(executedBody, "hello");
});
test("expired and rejected approvals never execute; unauthorized approver refused", async () => {
  const f = make({ ttlMs: 1, approvers: ["owner-1"] });
  const r = await f.run({ type: "message.send", body: "hi" }, async () => 1);
  assert.equal(f.approvals.decide(r.approvalId, true, "stranger").ok, false);
  await new Promise(res => setTimeout(res, 5));
  assert.equal(f.approvals.decide(r.approvalId, true, "owner-1").ok, false); // expired
  const f2 = make();
  const r2 = await f2.run({ type: "message.send", body: "hi" }, async () => 1);
  f2.approvals.decide(r2.approvalId, false, "owner");
  assert.equal((await f2.executeApproved(r2.approvalId, { type: "message.send", body: "hi" }, async () => 1)).status, "refused");
});
test("decision tokens verify and cannot be transplanted", async () => {
  const f = make();
  const a = await f.run({ type: "message.send", body: "one" }, async () => 1);
  const b = await f.run({ type: "message.send", body: "two" }, async () => 1);
  const recA = f.approvals.get(a.approvalId), recB = f.approvals.get(b.approvalId);
  assert.ok(f.approvals.verifyToken(a.approvalId, recA.decisionToken));
  assert.ok(!f.approvals.verifyToken(b.approvalId, recA.decisionToken));
  assert.ok(!f.approvals.verifyToken(a.approvalId, recB.decisionToken));
  assert.ok(!f.approvals.verifyToken(a.approvalId, "0".repeat(64)));
});
test("approval delivery failure fails closed and cancels the approval", async () => {
  const f = make({ onApprovalRequest: async () => { throw new Error("telegram down"); } });
  let ran = false;
  const r = await f.run({ type: "message.send", body: "hi" }, async () => { ran = true; });
  assert.equal(r.status, "approval_delivery_failed"); assert.equal(ran, false);
  assert.equal(f.approvals.get(r.approvalId).status, "cancelled");
});
test("executor failure after approval consumes it (no silent re-run)", async () => {
  const f = make();
  const action = { type: "message.send", body: "hi" };
  const r = await f.run(action, async () => 1);
  f.approvals.decide(r.approvalId, true, "owner");
  const failed = await f.executeApproved(r.approvalId, action, async () => { throw new Error("boom"); });
  assert.equal(failed.status, "execution_failed");
  assert.equal((await f.executeApproved(r.approvalId, action, async () => 1)).status, "refused");
});

/* --- outbox --- */
test("outbox: FIFO, deduplicated, restart-safe, key passed to executor", async () => {
  const o = new Outbox();
  o.enqueue("k1", { type: "message.send", body: "one" });
  assert.equal(o.enqueue("k1", { type: "message.send", body: "one" }).queued, false);
  o.enqueue("k2", { type: "message.send", body: "two" });
  const restored = Outbox.restore(o.snapshot());
  const seen = [];
  await restored.flush(async (a, { idempotencyKey }) => { seen.push([idempotencyKey, a.body]); });
  assert.deepEqual(seen, [["k1", "one"], ["k2", "two"]]);
  await restored.flush(async (a) => { seen.push(a.body); });
  assert.equal(seen.length, 2);
  assert.equal(restored.enqueue("k1", { type: "message.send" }).queued, false);
});
test("outbox stops at first failure, preserves order, rejects hostile snapshots", async () => {
  const o = new Outbox();
  o.enqueue("a", { type: "x.y" }); o.enqueue("b", { type: "x.z" });
  let fail = true; const seen = [];
  await o.flush(async (act) => { if (fail) throw new Error("offline"); seen.push(act.type); });
  assert.deepEqual(seen, []);
  fail = false;
  await o.flush(async (act) => { seen.push(act.type); });
  assert.deepEqual(seen, ["x.y", "x.z"]);
  assert.throws(() => Outbox.restore("not json"), FikadError);
  assert.throws(() => Outbox.restore(JSON.stringify({ v: 1, queue: [{ key: "k", action: { type: "BAD!" } }], done: [] })), FikadError);
  assert.throws(() => Outbox.restore(JSON.stringify({ v: 1, queue: [
    { key: "k", action: { type: "x.y" } }, { key: "k", action: { type: "x.y" } }], done: [] })), FikadError);
});
test("concurrent flush is refused, not interleaved", async () => {
  const o = new Outbox();
  o.enqueue("k", { type: "x.y" });
  let release; const gate = new Promise(r => { release = r; });
  const first = o.flush(async () => { await gate; });
  const second = await o.flush(async () => {});
  assert.equal(second.busy, true);
  release(); await first;
});

/* --- audit --- */
test("audit chain detects tampering; signed checkpoint detects rewritten history", async () => {
  const f = make();
  await f.run({ type: "message.read" }, async () => 1);
  const checkpoint = f.audit.checkpoint();
  assert.equal(f.audit.verify(checkpoint).ok, true);
  f.audit.entries[0].data.decision = "deny";
  assert.equal(f.audit.verify().ok, false);

  // Attacker recomputes a self-consistent chain from scratch:
  const forged = new AuditLog({ signingKey: "attacker-key" });
  forged.record("action.evaluated", { type: "message.read", decision: "allow" });
  forged.record("action.executed", { type: "message.read" });
  const honest = new AuditLog({ signingKey: "test-signing-key-0123456789" });
  honest.entries = forged.entries; honest.lastHash = forged.lastHash;
  assert.equal(honest.verify().ok, true);            // chain alone looks fine…
  assert.equal(honest.verify(checkpoint).ok, false); // …checkpoint exposes it
});

/* --- redaction & language --- */
test("secrets are redacted from summaries, logs, and errors", async () => {
  assert.ok(!redact("key " + "sk-" + "1234567890abcdefghij").includes("sk-1234"));
  assert.ok(!redact("token=abc123secret").includes("abc123secret"));
  assert.ok(!redact("bot " + "123456789:AA" + "Eabcdefghijklmnopqrstuvwxyz0123456789").includes("AAEabc"));
  const f = make();
  const r = await f.run({ type: "message.send", body: "hi", apiKey: "sk-" + "1234567890abcdefghij" },
    async () => 1, { summary: "send with " + "sk-" + "1234567890abcdefghij" });
  assert.ok(!r.summary.includes("sk-1234"));
  assert.ok(!JSON.stringify(f.audit.entries).includes("sk-1234"));
});
test("language detection: Ge'ez, Latin Amharic, English", () => {
  assert.equal(detectLanguage("ሰላም እንዴት ነህ").lang, "am");
  assert.equal(detectLanguage("selam wendime endet nesh zare").lang, "am");
  assert.equal(detectLanguage("hello how are you today").lang, "en");
});
test("canonical form folds -0 and normalizes unicode", () => {
  assert.equal(canonical({ a: -0 }), canonical({ a: 0 }));
  assert.equal(canonical({ a: "e\u0301" }), canonical({ a: "\u00e9" }));
});
