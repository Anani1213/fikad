# Changelog

## 0.3.0 — Fikad Immune
- New `fikad/immune` module: an immune system for AI agents.
  - `scanText` — explainable heuristic scanner for prompt injection,
    secret exfiltration, dangerous-action steering, impersonation and
    hidden payloads; zero-width/full-width obfuscation is normalised.
  - `Immune.guard(text, action)` — scanner + policy, stricter verdict wins.
  - Incident learning: every incident becomes a permanent regression
    case and a proposed policy rule (approve first, deny on repeat or
    critical). A human must approve the rule before it takes effect —
    an AI never rewrites its own guardrails.
  - Built-in red-team library (14 attack cases) replayed on demand;
    learned cases join it forever. One mistake, only once.
  - Incidents store only a redacted excerpt + hash, never raw secrets.
    Snapshot/restore for persistence. 13 new tests (37 total).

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
