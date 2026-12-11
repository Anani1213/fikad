import { test } from "node:test";
import assert from "node:assert/strict";
import { Fikad } from "../src/index.js";
import { TelegramApprovalChannel } from "../src/telegram.js";

function setup() {
  const calls = [];
  const fetchImpl = async (url, opts) => {
    calls.push({ url, body: JSON.parse(opts.body) });
    return { status: 200, json: async () => ({ ok: true, result: { message_id: 42 } }) };
  };
  const channel = new TelegramApprovalChannel({
    botToken: "test-bot-token",
    chatId: 555, allowedUserIds: [777], fetchImpl,
  });
  const fikad = new Fikad({
    signingKey: "test-signing-key-0123456789",
    approvers: ["777"],
    rules: [{ action: "message.send", decision: "approve" }],
    onApprovalRequest: (rec) => channel.sendApproval(rec),
  });
  return { calls, channel, fikad };
}
const update = (data, fromId = 777, chatId = 555) => ({
  callback_query: { id: "cb1", from: { id: fromId }, message: { chat: { id: chatId }, message_id: 42 }, data },
});

test("owner tap approves and executes exactly the approved action", async () => {
  const { calls, channel, fikad } = setup();
  const r = await fikad.run({ type: "message.send", body: "order ready" }, async () => 1,
    { summary: "Send: order ready" });
  assert.equal(r.status, "awaiting_approval");
  const sent = calls.find(c => c.url.endsWith("/sendMessage"));
  const data = sent.body.reply_markup.inline_keyboard[0][0].callback_data;
  assert.ok(Buffer.byteLength(data) <= 64);
  let executed = null;
  const res = await channel.handleUpdate(update(data), fikad,
    (action, rec) => fikad.executeApproved(rec.id, action, async (a) => { executed = a.body; }));
  assert.equal(res.status, "executed"); assert.equal(executed, "order ready");
});

test("stranger, wrong chat, and forged token are all refused", async () => {
  const { calls, channel, fikad } = setup();
  await fikad.run({ type: "message.send", body: "hi" }, async () => 1);
  const data = calls.find(c => c.url.endsWith("/sendMessage"))
    .body.reply_markup.inline_keyboard[0][0].callback_data;
  const exec = async () => { throw new Error("must not execute"); };
  assert.equal((await channel.handleUpdate(update(data, 999), fikad, exec)).ok, false);       // stranger
  assert.equal((await channel.handleUpdate(update(data, 777, 666), fikad, exec)).ok, false);  // wrong chat
  const forged = data.slice(0, -4) + "0000";
  assert.equal((await channel.handleUpdate(update(forged), fikad, exec)).ok, false);          // forged sig
  assert.equal((await channel.handleUpdate(update("garbage"), fikad, exec)).ok, false);
  assert.equal((await channel.handleUpdate({}, fikad, exec)).handled, false);
  // Approval is still pending for the real owner:
  const rec = [...fikad.approvals.pending.values()][0];
  assert.equal(rec.status, "pending");
});

test("reject tap rejects and never executes", async () => {
  const { calls, channel, fikad } = setup();
  await fikad.run({ type: "message.send", body: "hi" }, async () => 1);
  const data = calls.find(c => c.url.endsWith("/sendMessage"))
    .body.reply_markup.inline_keyboard[0][1].callback_data;
  const res = await channel.handleUpdate(update(data), fikad,
    async () => { throw new Error("must not execute"); });
  assert.equal(res.status, "rejected");
});

test("channel refuses an empty allowlist", () => {
  assert.throws(() => new TelegramApprovalChannel({
    botToken: "x", chatId: 1, allowedUserIds: [], fetchImpl: async () => {},
  }));
});
