# Security Policy

Fikad is a security library; we treat its own security accordingly.

## Reporting a vulnerability

Please report vulnerabilities privately to the maintainer (GitHub:
[@Anani1213](https://github.com/Anani1213)) rather than opening a public
issue. Include a minimal reproduction. We will acknowledge, fix, and
credit reporters who wish to be credited.

## Design principles

- **Fail closed.** Unknown actions, missing amounts, wrong currencies,
  expired approvals, unreachable approvers, and invalid input all result
  in *nothing executing*.
- **No weak fallbacks.** SHA-256 is SHA-256 everywhere; IDs come from a
  CSPRNG or not at all. A silent downgrade is a vulnerability.
- **The approved action is the executed action.** Actions are validated,
  cloned, frozen, and fingerprinted before a human sees them, and the
  stored copy — not the caller's object — is what executes.
- **Secrets stay out of logs.** Summaries, audit entries, and error
  messages pass through redaction.
- **Honest semantics.** Offline delivery is at-least-once with
  deduplication, not a false promise of exactly-once. See
  [docs/threat-model.md](docs/threat-model.md) for what Fikad does and
  does not protect against.

## Operational guidance

- Always configure a long, random `signingKey` in production. It signs
  approval decision tokens and audit checkpoints. Keep it in a secret
  manager, never in source control.
- Restrict `approvers` / `allowedUserIds` to the smallest possible set.
- Persist audit checkpoints somewhere the agent cannot write, and verify
  them periodically.
- Pass idempotency keys through to downstream systems (payment and
  messaging APIs) so retries cannot double-charge or double-send.
