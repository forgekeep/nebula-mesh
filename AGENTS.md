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
- A security fix without an advisory of its own must say so and name the
  advisory whose class it closes (`v0.23.9` does this for the unblock route).
  Do not imply that the advisory covers the route or that it lists a patched
  version it does not.
- Publish the advisory before editing the notes so the link resolves, and keep
  the generated changelog and compare link below the summary. Edit the
  published release, never the `header:` template, which cannot know the
  advisory id.
- Name the release as a security release in its first sentence. A generic
  changelog entry such as `fix(authz): …` does not tell an operator to upgrade.

## Release automation

- The `release` environment has no required reviewers: pushing a `v*` tag
  starts the release without a manual approval. Do not wait for one.
- The `verify` job is the gate. It refuses a tag whose commit is not an
  ancestor of `origin/main`, or whose `build / test / lint` and `docker build`
  checks did not pass on that exact commit. A green pull request is not enough:
  a rebase merge creates a new commit, so its own push-triggered CI has to pass
  before tagging.
- The environment also restricts deployments to `v*` tags. Keep that policy:
  it is what stops a branch ref from deploying.

