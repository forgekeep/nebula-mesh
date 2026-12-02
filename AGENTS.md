# Repository Agent Rules

## Security invariants

- Before changing authentication, authorization, secret ingress, cryptography,
  persistence, audit logging, or a public endpoint, read
  `docs/security/invariants.md` and preserve every applicable invariant.
- A change that affects an invariant must add or update a negative regression
  test. Reference the invariant ID in the test name or its adjacent comment.
- Update the invariant document when its rule, scope, exception, or code/test
  anchors change. Do not create branch-specific security review reports in the
  repository unless the user explicitly requests a persistent report.
- Treat `docs/security/threat-model.md` as the architecture and residual-risk
  baseline. Treat `docs/security/invariants.md` as the normative implementation
  contract.

## Release notes

- A release that ships a security fix must not keep the generated goreleaser
  header. Replace it with a short summary of what the fix changes, the action
  an operator must take (target version, migration, configuration), and a link
  to the published advisory:
  `**Security advisory:** [GHSA-…](https://github.com/forgekeep/nebula-mesh/security/advisories/GHSA-…)`.
- Publish the advisory before editing the notes so the link resolves, and keep
  the generated changelog and compare link below the summary. Edit the
  published release, never the `header:` template, which cannot know the
  advisory id.
- Name the release as a security release in its first sentence. A generic
  changelog entry such as `fix(authz): …` does not tell an operator to upgrade.

