// Example: a shop assistant agent whose sensitive actions need the
// owner's Telegram approval. Run with environment variables set:
//   TELEGRAM_BOT_TOKEN, OWNER_CHAT_ID, OWNER_USER_ID, FIKAD_SIGNING_KEY
import { Fikad } from "../src/index.js";
import { TelegramApprovalChannel } from "../src/telegram.js";

const channel = new TelegramApprovalChannel({
  botToken: process.env.TELEGRAM_BOT_TOKEN,
  chatId: process.env.OWNER_CHAT_ID,
  allowedUserIds: [process.env.OWNER_USER_ID],
});

const fikad = new Fikad({
  signingKey: process.env.FIKAD_SIGNING_KEY,
  approvers: [String(process.env.OWNER_USER_ID)],
  rules: [
    { action: "message.read", decision: "allow" },
    { action: "message.send", decision: "approve" },
    { action: "payment.send", decision: "allow", maxAmount: 500, currency: "ETB" },
  ],
  onApprovalRequest: (rec) => channel.sendApproval(rec),
});

async function executeAction(action) {
  // Your real tool implementations go here.
  console.log("Executing:", action.type, action);
  return { ok: true };
}

// In your webhook handler:
//   await channel.handleUpdate(update, fikad,
//     (action, rec) => fikad.executeApproved(rec.id, action, executeAction));

const result = await fikad.run(
  { type: "payment.send", amount: 5000, currency: "ETB", to: "supplier" },
  executeAction,
  { summary: "Pay 5,000 ETB to supplier" }
);
console.log(result.status); // "awaiting_approval" — owner must tap ✅
