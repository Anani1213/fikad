// Telegram approval channel for Fikad.
//
// The owner receives an approval request with ✅ / ❌ buttons. A tap is
// accepted only if ALL of these hold:
//   1. it comes from an allowlisted Telegram user ID,
//   2. in the expected chat,
//   3. carrying the HMAC decision token minted for that exact approval
//      (when Fikad is configured with a signingKey — strongly recommended).
// The bot token is never logged and is redacted from every error.

import { FikadError, redact, timingSafeEqual } from "./index.js";

const CALLBACK_PREFIX = "fk1";

export class TelegramApprovalChannel {
  constructor({ botToken, chatId, allowedUserIds, fetchImpl = globalThis.fetch, apiBase = "https://api.telegram.org" } = {}) {
    if (!botToken || typeof botToken !== "string") throw new FikadError("invalid_option", "botToken is required");
    if (chatId == null) throw new FikadError("invalid_option", "chatId is required");
    if (!Array.isArray(allowedUserIds) || allowedUserIds.length === 0)
      throw new FikadError("invalid_option", "allowedUserIds must be a non-empty array — never accept approvals from everyone");
    if (typeof fetchImpl !== "function") throw new FikadError("invalid_option", "fetch is unavailable; pass fetchImpl");
    this.botToken = botToken;
    this.chatId = String(chatId);
    this.allowedUserIds = new Set(allowedUserIds.map(String));
    this.fetch = fetchImpl;
    this.apiBase = apiBase.replace(/\/$/, "");
  }

  async #api(method, payload) {
    let res;
    try {
      res = await this.fetch(`${this.apiBase}/bot${this.botToken}/${method}`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(payload),
      });
    } catch (err) {
      throw new FikadError("telegram_unreachable", redact(String(err?.message || err)));
    }
    const data = await res.json().catch(() => null);
    if (!data?.ok) throw new FikadError("telegram_error", redact(data?.description || `Telegram ${method} failed (${res.status})`));
    return data.result;
  }

  #callbackData(decision, rec) {
    // Telegram limits callback_data to 64 bytes. The decision token is
    // truncated to 96 bits, which is ample against forgery here because
    // the tap must also come from an allowlisted user in the right chat.
    const sig = rec.decisionToken ? rec.decisionToken.slice(0, 24) : "";
    return `${CALLBACK_PREFIX}:${decision}:${rec.id}:${sig}`;
  }

  /** Use as Fikad's onApprovalRequest. */
  async sendApproval(rec) {
    const text = `🤖 Approval requested\n\n${rec.summary}\n\nAction: ${rec.action.type}\nExpires: ${new Date(rec.expiresAt).toISOString()}`;
    return this.#api("sendMessage", {
      chat_id: this.chatId,
      text,
      reply_markup: {
        inline_keyboard: [[
          { text: "✅ Approve", callback_data: this.#callbackData("a", rec) },
          { text: "❌ Reject", callback_data: this.#callbackData("r", rec) },
        ]],
      },
    });
  }

  /**
   * Handle a Telegram update. `execute(action, rec)` runs the approved
   * action (typically `fikad.executeApproved(rec.id, rec.action, fn)`).
   * Returns a result object; never throws on malformed/hostile updates.
   */
  async handleUpdate(update, fikad, execute) {
    const cb = update?.callback_query;
    if (!cb || typeof cb.data !== "string") return { handled: false, reason: "not a callback query" };

    const fromId = String(cb.from?.id ?? "");
    const chatId = String(cb.message?.chat?.id ?? "");
    const answer = (text) => this.#api("answerCallbackQuery", { callback_query_id: cb.id, text }).catch(() => {});

    if (!this.allowedUserIds.has(fromId)) { await answer("Not authorized."); return { handled: true, ok: false, reason: "unauthorized user" }; }
    if (chatId !== this.chatId) { await answer("Wrong chat."); return { handled: true, ok: false, reason: "wrong chat" }; }

    const parts = cb.data.split(":");
    if (parts.length !== 4 || parts[0] !== CALLBACK_PREFIX || !["a", "r"].includes(parts[1])) {
      await answer("Invalid request."); return { handled: true, ok: false, reason: "malformed callback data" };
    }
    const [, decision, approvalId, sig] = parts;
    const rec = fikad.approvals.get(approvalId);
    if (!rec) { await answer("This request no longer exists."); return { handled: true, ok: false, reason: "unknown approval" }; }

    if (rec.decisionToken) {
      if (!sig || !timingSafeEqual(sig, rec.decisionToken.slice(0, 24))) {
        await answer("Invalid signature."); return { handled: true, ok: false, reason: "bad decision token" };
      }
    }

    const decided = fikad.approvals.decide(approvalId, decision === "a", fromId);
    if (!decided.ok) { await answer(`Cannot decide: ${decided.reason}`); return { handled: true, ok: false, reason: decided.reason }; }

    if (decision === "r") {
      await answer("Rejected.");
      await this.#edit(cb, `❌ Rejected\n\n${rec.summary}`).catch(() => {});
      return { handled: true, ok: true, status: "rejected", approvalId };
    }

    await answer("Approved — executing…");
    const result = await execute(rec.action, rec);
    const label = result?.status === "executed" ? "✅ Approved & executed" : `⚠️ Approved, result: ${result?.status ?? "unknown"}`;
    await this.#edit(cb, `${label}\n\n${rec.summary}`).catch(() => {});
    return { handled: true, ok: result?.status === "executed", status: result?.status, approvalId, result };
  }

  #edit(cb, text) {
    return this.#api("editMessageText", {
      chat_id: cb.message.chat.id,
      message_id: cb.message.message_id,
      text,
    });
  }
}
