# Fikad (ፍቃድ)

**The trust runtime for AI agents.**

AI agents can now send messages, pay money, delete files, and act in your
name. Fikad is the layer that decides what an agent is *allowed* to do —
built for the real world: low-end phones, intermittent internet, and
low-resource languages, not just offices with perfect connectivity.

*ፍቃድ (fikad) means "permission" in Amharic. Built in Ethiopia.*

## Why

Most agent frameworks answer *"what can the agent do?"* Almost none answer
*"what may the agent do, who approved it, and can we prove it later?"*
Fikad is that missing layer, as a zero-dependency library you drop in
front of every tool call.

## The hard problems it solves

1. **Default-deny permissions.** An agent can do nothing unless a rule
   allows it. Deny wins over allow regardless of rule order. Amount and
   currency guards fail closed: a missing amount, a wrong currency, or an
   amount over the auto-limit all escalate to a human.
2. **Approval bound to the exact action.** When a human taps ✅, they
   approve one specific action, fingerprinted with SHA-256 over a
   canonical form. If the agent changes a single character afterwards,
   execution is refused. Approvals are single-use and expire.
3. **Deduplicated offline execution.** Actions queue while offline and
   flush in order when connectivity returns, deduplicated by idempotency
   key, restart-safe via snapshot/restore. (Delivery is at-least-once —
   the executor receives the idempotency key to dedupe downstream, because
   true exactly-once across a network is impossible. We say so plainly.)
4. **Tamper-evident audit.** Every decision is hash-chained; rewriting
   history breaks the chain. Optional HMAC checkpoints make even a fully
   recomputed chain unforgeable without the signing key.
5. **Secrets never leak.** API keys, bot tokens, and passwords are
   redacted before they can reach summaries, logs, or approval screens.

Plus language detection for Ge'ez-script and Latin-script Amharic, so
agents can meet people in the language they actually write.

## Quick start

```js
import { Fikad } from "fikad";

const fikad = new Fikad({
  signingKey: process.env.FIKAD_SIGNING_KEY, // long random secret
  rules: [
    { action: "message.read", decision: "allow" },
    { action: "message.send", decision: "approve" },
    { action: "payment.send", decision: "allow", maxAmount: 500, currency: "ETB" },
    { action: "file.delete", decision: "deny" },
  ],
  onApprovalRequest: async (rec) => {
    // Send the owner ✅ / ❌ buttons (Telegram, WhatsApp, your own UI).
    await notifyOwner(rec.summary, rec.id, rec.decisionToken);
  },
});

const result = await fikad.run(
  { type: "payment.send", amount: 5000, currency: "ETB", to: "supplier" },
  async (action) => pay(action),
  { summary: "Pay 5,000 ETB to supplier" }
);
// result.status === "awaiting_approval" — nothing has been paid yet.
// After the owner approves:
await fikad.executeApproved(result.approvalId,
  { type: "payment.send", amount: 5000, currency: "ETB", to: "supplier" },
  async (action) => pay(action));
```

## Telegram approvals

```js
import { TelegramApprovalChannel } from "fikad/telegram";

const channel = new TelegramApprovalChannel({
  botToken: process.env.TELEGRAM_BOT_TOKEN,
  chatId: process.env.OWNER_CHAT_ID,
  allowedUserIds: [process.env.OWNER_USER_ID], // only this person may approve
});
// const fikad = new Fikad({ ..., onApprovalRequest: (rec) => channel.sendApproval(rec) });
// In your webhook: await channel.handleUpdate(update, fikad,
//   (action, rec) => fikad.executeApproved(rec.id, action, executeAction));
```

A tap is accepted only from an allowlisted user, in the expected chat,
carrying the HMAC decision token minted for that exact approval.

## Offline queue

```js
await fikad.run(action, executor, { online: false, idempotencyKey: "order-123" });
// ...when connectivity returns:
await fikad.outbox.flush(async (action, { idempotencyKey }) =>
  send(action, { idempotencyKey }));
const saved = fikad.outbox.snapshot(); // persist anywhere; restore after restart
```

## Fikad Immune — learn from every attack

An immune system for your agents: it scans untrusted text (tool output,
web pages, emails) for prompt injection and secret exfiltration, learns
from every incident, and makes sure the same mistake happens only once.

```js
import { Immune } from "fikad/immune";

const immune = new Immune({ policy: fikad.policy });

// Before the agent acts on untrusted text:
const { verdict, scan } = immune.guard(toolOutput, action);
// verdict: "allow" | "approve" | "deny" — scanner + policy, stricter wins

// An attack was blocked or a mistake slipped through:
const { proposal } = immune.recordIncident({
  actionType: "message.send", source: "tool:email", severity: "high",
  text: toolOutput,
});
// proposal is a learned defence rule. It does nothing until a human
// approves it — an AI never rewrites its own guardrails:
immune.approveProposal(proposal.id, "owner");

// Replay every known attack against today's defences:
const report = immune.redTeam(); // { total, blocked, failed }
```

Every incident becomes a permanent regression case; repeat attacks
escalate the proposed rule from "approve" to "deny". Incidents store
only a redacted excerpt and a hash — never raw secrets.

## Security

See [SECURITY.md](SECURITY.md) and the [threat model](docs/threat-model.md).
Highlights: only JSON-safe plain data can be approved or executed (no
functions, NaN, circular graphs, or `__proto__` keys); actions are cloned
and frozen at evaluation time so they cannot be mutated mid-flight; IDs
come from a CSPRNG and Fikad refuses to mint them without one; SHA-256 is
real SHA-256 in every environment — there is no weak fallback hash.

## Status

v0.3 core + Immune, zero dependencies, adversarially tested (`npm test`).
Roadmap: WhatsApp channel, hosted dashboard, team roles, MCP gateway,
human verification, policy-as-code, more African languages.

## License

MIT
