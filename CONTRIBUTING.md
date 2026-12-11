# Contributing

Thanks for helping build Fikad.

- Run tests with `npm test` (Node 18+). Every behavior change needs a test.
- Security-sensitive changes should explain, in the pull request, which
  threat they address (see `docs/threat-model.md`).
- Keep the zero-runtime-dependency rule. If a feature needs a dependency,
  it belongs in a separate adapter package.
- Fail closed: when in doubt, the answer is "nothing executes".
