# Fikad Threat Model

## Assets
- The owner's money, accounts, messages, and reputation — everything an
  agent can touch.
- Approval integrity: a human's "yes" must mean yes to *that* action.
- The audit trail: proof of who approved what, and when.
- Secrets: API keys, bot tokens, passwords.

## Adversaries
1. **A manipulated agent** (prompt injection): tries to perform actions
   the owner never intended, change an action after approval, replay an
   old approval, or leak secrets into logs and messages.
2. **A malicious or careless approver channel**: forged callbacks,
   approvals from the wrong person or chat, transplanted tokens.
3. **An attacker with log/database write access**: rewrites history to
   hide an action.
4. **An unreliable environment**: connectivity drops mid-execution,
   processes restart, requests are retried.

## Defenses
| Threat | Defense |
|---|---|
| Agent performs an unlisted action | Default-deny policy; deny wins over allow |
| Agent exceeds a spending cap | Amount/currency guards escalate to approval; missing amount fails closed |
| Action changed after approval | SHA-256 fingerprint over canonical form; mismatch is refused |
| Approval replay | Single-use consumption *before* execution; expiry |
| Forged approval tap | Approver allowlist + expected chat + HMAC decision token, constant-time comparison |
| History rewritten | Hash-chained audit; optional HMAC checkpoints |
| Secrets in logs/screens | Redaction of known secret shapes and secret-named fields |
| Duplicate execution after retry/restart | Idempotency-key deduplication; executor receives the key for downstream dedupe |
| Resource exhaustion | Bounded queues, pending approvals, payload size/depth/node limits |
| Prototype pollution / exotic payloads | Only JSON-safe plain data; `__proto__`/`constructor`/`prototype` keys rejected |
| Mutation mid-flight | Actions are cloned and frozen at evaluation time |

## Out of scope (explicitly)
- **A compromised owner device or signing key.** If the attacker holds
  the owner's Telegram account or the `signingKey`, Fikad cannot tell
  them apart from the owner. Protect both.
- **Executor correctness.** Fikad gates *whether* an action runs; what
  the executor does with an approved action is the application's job.
- **True exactly-once delivery.** Impossible across a network when a
  side effect can succeed while its acknowledgement is lost. Fikad
  provides at-least-once delivery with deduplication and hands the
  idempotency key to the executor for downstream deduplication.
- **Social engineering of the approver.** Fikad shows the exact summary
  and action type; humans must still read before tapping ✅. Summaries
  should be written by trusted application code, never copied from
  untrusted agent output without review.
- **Availability of the approval channel.** If Telegram is down,
  approvals fail closed and nothing executes. That is deliberate.
