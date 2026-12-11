# Changelog

## 0.2.0 — security hardening release
- Real SHA-256 in every environment (removed the weak fallback hash);
  HMAC-SHA256 decision tokens and audit checkpoints.
- Deny-wins policy evaluation; amount/currency guards fail closed
  (missing amount, wrong currency, NaN/negative amounts can no longer
  slip past a cap).
- Actions are validated (JSON-safe plain data only), cloned, and frozen;
  `__proto__`/`constructor`/`prototype` keys are rejected.
- Approval IDs from a CSPRNG; approver allowlists; bounded pending
  approvals and outbox; concurrent-flush protection.
- Telegram approval channel with user/chat allowlists and signed
  callback tokens.
- TypeScript definitions, CI, threat model, security policy.

## 0.1.0
- Initial core: policy engine, bound approvals, offline outbox,
  hash-chained audit, secret redaction, Amharic language detection.
