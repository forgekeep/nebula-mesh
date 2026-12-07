# Threat model

STRIDE threat model for nebula-mesh (`nebula-mgmt` control plane + `nebula-agent`).
It records the assets at stake, the entry points and trust boundaries, the
attacks considered per boundary, the mitigations in place (with code / ADR /
issue references), and the residual risks that are accepted by design.

This document is a living baseline: when an entry point, asset, or mitigation
changes, update the relevant section so the "verified safe" conclusions stay
reproducible rather than living only in issue comments (#178).

Reporting process and supported versions: see [SECURITY.md](../../SECURITY.md).

## 1. System overview

```
            untrusted internet
                   │
        ┌──────────┴───────────┐
        │   nebula-mgmt        │   control plane (HIGH VALUE)
        │  ┌────────────────┐  │   - signs Nebula certificates
        │  │ API  /api/v1   │  │   - holds CA private keys + master KEK
        │  │ Web  /ui       │  │   - holds operator creds + enroll tokens
        │  │ PKI / keystore │  │
        │  │ store (SQLite) │  │   data at rest: enc. CA keys, hashes
        │  └────────────────┘  │
        └──────────┬───────────┘
       enroll/poll │ (TLS)
        ┌──────────┴───────────┐
        │   nebula-agent       │   on each host: enroll, poll, write files
        └──────────┬───────────┘
                   │
            slackhq/nebula        overlay data plane (OUT OF SCOPE — upstream)
```

Trust zones, from least to most trusted:

| Zone | Principal | Authenticates with |
|------|-----------|--------------------|
| Public | anonymous | none (`/healthz`, `/readyz`, optionally `/metrics`) |
| Agent | an enrolled or importing host | purpose-scoped bootstrap token for registration, then Ed25519 proof-of-possession |
| Operator (non-admin) | an operator session / API key | bcrypt login (+ TOTP), or bearer API key; scoped to **owned** CAs |
| Operator (admin) | an admin operator | same, plus the `admin` role gate |
| Host/operator | the deployer | env (`NEBULA_MGMT_MASTER_KEY`), CLI, config file |

## 2. Assets

| ID | Asset | Protection at rest / in transit | References |
|----|-------|--------------------------------|------------|
| A1 | CA private keys | Envelope encryption: per-CA DEK (AES-256-GCM) wrapped under the master KEK; never written in plaintext. Zeroized on the error path and after decode. | ADR 0001, ADR 0003; `internal/keystore`; #181, #196 |
| A2 | Master KEK (`NEBULA_MGMT_MASTER_KEY`) | Supplied via env only; never logged, never in argv. It decrypts CA material and derives the credential-verifier root; decoded buffer zeroized after construction. | ADR 0003, ADR 0010; #196, #338 |
| A3 | Operator credentials & sessions | Passwords bcrypt-hashed; API keys, sessions, and TOTP recovery codes use purpose-separated versioned HMAC verifiers derived from the master key. TOTP seeds are AES-256-GCM sealed under the master key with operator-bound AAD (`SEC-TOTP-001`). Cookies use `HttpOnly` + `SameSite=Lax` + `Secure`-gated. The management CLI reads operator API keys and new passwords from private files, not argv. | ADR 0010; `internal/web/session.go`; `SEC-CLI-001`; #180, #338 |
| A4 | Enrollment tokens | `crypto/rand` UUID, purpose-separated HMAC verifier at rest, single-use via an atomic conditional consume; bound to a specific `host_id`. The agent reads a private token file instead of accepting the value in argv. | ADR 0004, ADR 0010; #197, #338 |
| A5 | Certificate-signing authority | Every sign path is gated by `checkIssuanceAllowed` (blocked host / disabled operator → refuse). | GHSA-339v-266x-79xr; `internal/revocation` |
| A6 | Network topology & host metadata | Reads scoped to the caller's owned CAs/networks; revocation blocklist scoped per-CA; managed webhook delivery scoped by the event CA owner. The deployer-owned static webhook remains server-wide. | #154, #203; `internal/webhook` |
| A7 | Existing-mesh import material | CA signing key is encrypted on ingress; import token uses a purpose-separated HMAC verifier; snapshots contain allowlisted public topology and never `host.key`. | ADR 0010; `internal/caimport`, `internal/agent/discovery.go`, `internal/secretingress` |

## 3. Entry points & trust boundaries

| ID | Entry point | Boundary crossed | AuthN | AuthZ |
|----|-------------|------------------|-------|-------|
| E1 | Management API `/api/v1/*` | public → operator | bearer API key | `canAccessHost/Network/CA`; admin gate on operator/settings/blocklist/audit |
| E2 | Web UI `/ui/*` | public → operator | session cookie + CSRF | session role + ownership checks; `requireAdmin` group |
| E3 | Agent enroll `POST /api/v1/enroll` | public → agent | single-use enroll token | token bound to `host_id`; issuance guard |
| E4 | Agent poll `GET /api/v1/agent/updates` | agent → control plane | Ed25519 proof-of-possession | identity = matched cert fingerprint; per-CA data scope |
| E5 | OIDC login | public → operator | IdP (OIDC code flow) | state + single-use code; JIT role defaults to `user` |
| E6 | CLI / config / env | host operator → process | local OS trust | n/a (deployer is trusted) |
| E7 | Unauthenticated probes `/healthz` `/readyz` `/metrics` | public | none / optional bearer | redacted output; `/metrics` opt-in auth |
| E8 | Agent import `POST /api/v1/agent/import/*` | public → importing host | reusable `nmi_` session token + one-time X25519 host-key proof | token bound to session/CA/Network; certificate must verify under exact imported CA |

## 4. STRIDE per entry point

### E1 — Management API
- **Spoofing**: API key required; keys use purpose-separated HMAC verifiers at rest, are revocable, and disabled operators are rejected on every request (#147, ADR 0010).
- **Tampering**: write actions ownership-checked; input bounded (host name/groups #186, firewall selectors #195). Mobile profile settings reject unknown or missing fields, non-IP DNS resolvers, duplicates, and oversized lists or domains.
- **Repudiation**: mutating actions write an audit-log entry; audit-log read is admin-gated.
- **Information disclosure**: list/read scoped to owned CAs in SQL (#154); blocklist scoped per-CA (#203); mobile profile settings are scoped through their Network and owning CA; no cross-tenant IDOR (403 not 404 side-channel documented & accepted).
- **DoS**: request body capped + HTTP timeouts (#185), and a listener-wide idle connection budget (`SEC-AVAIL-001`). Per-IP rate limiting (#52) trusts forwarded addresses only through the trusted proxy chain (`SEC-AVAIL-002`). Use edge controls for connection and handshake floods; the idle budget is not an active connection limit. Authenticated legitimate-use DoS is out of scope (SECURITY.md).
- **Elevation**: no general "update operator" sink → no `role` mass-assignment (Netmaker CVE-2026-29195 class refuted); admin-only operator/settings endpoints.

### E2 — Web UI
- **Spoofing / Tampering**: CSRF double-submit token on every `/ui` mutation; constant-time login (#180); TOTP step non-skippable.
- **Information disclosure**: SSE `/ui/events` authenticated and scoped to owned networks, fail-closed.
- **Elevation**: `requireAdmin` gates operator/settings management.
- **Session**: the session bearer and CSRF token rotate on privilege transition; duplicate session cookies are rejected. Sessions are invalidated on logout, operator disable and re-enable, and password reset (#204).

### E3 — Agent enroll
- **Spoofing / Replay**: token has a purpose-separated HMAC verifier, is single-use (atomic consume, #197), TTL-bounded, and bound to a `host_id` server-side — a token cannot enroll a different host. Block and unblock invalidate unused tokens transactionally, including for finalized imported hosts.
- **Rekey authorization**: pending-rekey tokens are sealed to the current certificate's X25519 public key. The Ed25519 poll credential alone cannot recover a token or replace the Nebula identity. If both current private keys are compromised, recovery uses an operator-issued `/reenroll` token delivered outside the poll channel.
- **Elevation**: certificate fields (`Name`, `NebulaIPs`, `Groups`) come from the DB host row, not the request body.
- **Concurrent identity edits**: enrollment re-checks those certificate-bound fields inside the token-consume transaction. A change after signing preserves `pending_rekey`, so the agent must re-enroll for the newer durable identity.
- **Issuance abuse**: blocked host / disabled operator refused before signing (GHSA-339v-266x-79xr).

### E4 — Agent poll
- **Spoofing**: identity is the certificate fingerprint; the Ed25519 PoP signature is verified against *that host's* `signing_pub_pem`. Host A cannot poll as host B without B's signing key.
- **Replay**: per-host nonce + ±5 min timestamp window.
- **Retry containment**: a failed local re-enrollment waits with a context-aware exponential backoff (1 second through 1 minute) before creating the next immediately-polling Poller, preventing persistent local failures from producing an unbounded authenticated request loop.
- **Information disclosure**: peer config is scoped to the polling host's network. The blocklist is scoped to the host's CA and, during trust overlap, its active same-owner successor; legacy orphan rows remain a fail-safe exception (#203).
- **Revocation**: blocked → `403`; deleted → `410`; rotation overlap bounded by `prev_cert_fingerprint` / `cert_rotated_at`.

### E5 — OIDC
- **Spoofing / CSRF**: a protected, expiring browser cookie correlates the callback with the login start. The callback exchanges the authorization code with PKCE (S256), verifies the ID token and its nonce, and durably consumes an eligible proof once.
- **DoS**: login starts and rejected callbacks do not allocate shared login state. Per-IP rate limiting still applies to both routes.
- **Elevation**: JIT-provisioned operators default to role `user`, never `admin`; email-verification enforced. Identity binding uses issuer and subject. A username collision allocates a unique username rather than linking accounts or blocking first-time provisioning.
- **Revocation**: callbacks for disabled operators do not create sessions. Re-enabling an operator deletes any sessions inserted while disabled. Protected, signed offboarding events can revoke a linked OIDC operator's sessions and API keys immediately. A fresh callback that confirms the identity no longer satisfies the configured allowlists applies the same revocation. The access management system must send an event for immediate revocation when no callback occurs.
- **Open redirect**: post-login redirect hardcoded to `/ui/`.

### E6 — CLI / config / env
- The deployer is trusted. Hardening: master key env-only; SSRF guards on `alerts.webhook_url` / `oidc.issuer` (#188); TLS required unless loopback or explicit `--insecure-http` (#179); rejected unclassified CLI arguments are described without echoing their values (`SEC-DIAGNOSTIC-001`).

### E7 — Unauthenticated probes
- `/readyz` redacts DB error text (#187); `/debug/vars` and `/metrics` are bearer-gated / opt-in auth (#187).

### E8 — Existing mesh import
- **Revocation integrity**: the operator supplies the current CA blocklist from a trusted record outside the import. Finalization refuses disagreement between that list and persisted snapshots; signed snapshots do not authorize revocation changes.
- **Spoofing**: the reusable token alone is insufficient. Registration requires a short-lived server challenge and X25519/HMAC proof from the private key matching the submitted, CA-verified host certificate; the private key is never uploaded.
- **Replay / token theft**: `nmi_` tokens are random, use purpose-separated HMAC verifiers at rest, are TTL- and session-bound, rotatable, and invalid after cancel/finalize. Challenges are single-use and bind the certificate fingerprint, Ed25519 signing key and sanitized payload hash. Expected host count limits fleet expansion.
- **Ambiguous response recovery**: the agent retries one exact final payload and accepts a signed poll only after retry returns `409 import_challenge_used`. Explicit conflicts, including `422 import_payload_conflict`, cannot be confirmed through an old registration.
- **Information disclosure**: discovery constructs an allowlist snapshot. It uploads public certificates, routes, endpoints and normalized policy, but no host private key, CA private key, inline secrets or unsupported setting values. Request bodies and raw tokens are not audited.
- **Tampering / cutover**: imported hosts remain `importing`, and signed polls return `import_pending` without updates. Preview exposes conflicts and the proposed Host status. Finalize requires inventory confirmation, warning acknowledgements and revision compare-and-swap. Inside the transaction it recomputes blocklist consensus from persisted snapshots, requires an exact caller match, compares proposal and staged Host fingerprints with the snapshot fingerprint, links matching blocklist rows and preserves those Hosts as `blocked`.
- **DoS**: public challenge and registration bodies are capped and use the shared per-IP limiter. The store also limits outstanding challenges to two per certificate fingerprint and `min(4096, max(2, 2 * expected_hosts))` per session, or 4096 when the inventory size is unknown. Creation removes expired and consumed rows before counting; token rotation, cancel and finalize remove all remaining challenges transactionally. Operators can therefore revoke outstanding proof state without leaving durable rows; ordinary mutations remain frozen only while collection is active.

## 5. Cross-cutting mitigations

- **Transport**: TLS by default; non-loopback plaintext bind refused unless opted in (#179).
- **Crypto**: AES-256-GCM protects CA material and TOTP seeds; a HKDF-SHA-256 root derived from the same master key produces purpose-separated HMAC-SHA-256 credential verifiers (ADR 0010, `SEC-CREDENTIAL-001`). Both CA-key envelope layers bind the owning `ca_id` as AAD, so an envelope copied between CA rows fails to decrypt (envelopes sealed before the binding load via a nil-AAD fallback and are backstopped by a key/cert public-key consistency check at load). TOTP ciphertext binds its distinct purpose and operator ID as AAD (`SEC-TOTP-001`); key material is zeroized where owned by the application (#181, #196).
- **Input**: strict JSON decode for ordinary APIs; bounded, fail-closed
  multipart parsing for cryptographic secret ingress; body caps and length
  bounds on cert-embedded fields (#186, #195; `SEC-SECRET-001`).
- **Tenant isolation**: lifecycle events carry a non-serialized CA scope. Managed webhook targets are selected only from subscriptions owned by that CA's operator; empty or unknown scope selects none. The static config target is explicitly deployer-wide.
- **Mobile bundles**: generation uses the current CA blocklist and enrolled relay inventory, applies the per-Network private-remote policy, and commits a newly issued certificate only after every bundle input and the rendered config succeed. The final certificate write atomically re-checks durable Host and owner status so concurrent revocation wins.
- **Tooling baseline**: `golangci-lint` (pinned), standalone `gosec`, and `govulncheck` gate every PR, plus ADR-0009 generative fuzzing in CI.

## 6. Residual risks & accepted trade-offs

| Risk | Why accepted | Compensating control |
|------|--------------|----------------------|
| A compromised `nebula-mgmt` can mint a certificate for any host | Inherent to a control plane that holds the CA (headscale/Tailnet-Lock class) | Protect the control plane: TLS, durable revocation, least-privilege deploy |
| Authenticated legitimate-use DoS | Explicitly out of scope (SECURITY.md) | Rate limits + body caps reduce blast radius |
| Pre-fix orphan blocklist rows (host already deleted, no `ca_id`) are broadcast to all CAs | Cannot recover the CA for an orphan; never weaken revocation | Fail-safe broadcast only; all new revocations are CA-scoped (#203) |
| TOCTOU between an authorization re-check and a mutating SQL statement | Host block, delete, and unblock authorize inside the write transaction, so a disabled owner cannot commit any of them. Other mutating routes still re-check actor and ownership before the write, and the window is small | `isActiveAdmin` re-reads role from DB per request (#147); `BlockHostForOperator`, `DeleteHostForOperator`, and `UnblockHostForOperator` bind the check to the transaction (`SEC-TENANT-001`) |
| Plaintext / no-TLS deployments | Out of scope when not following the README | TLS-by-default + loopback-only insecure bind (#179) |
| Database-only credential verifier theft | A DB dump cannot compute an accepted HMAC verifier without the matching master key; a compromise of both remains control-plane compromise | Purpose-separated keyed verifiers, master-key ingress controls, and the irreversible cutover (ADR 0010, `SEC-CREDENTIAL-001`) |
| Old database pages and backups may retain TOTP plaintext from before migration 029 | The migration protects current logical rows but cannot revoke copies already taken or guarantee forensic erasure of SQLite history | Operators should re-enroll TOTP and retire pre-upgrade backups when exposure of those copies is plausible (`SEC-TOTP-001`) |
| A stolen live `nmi_` token lets an attacker submit certificates whose private keys they control under the imported CA | A fleet token must be reusable during asynchronous collection | Short TTL, exact CA/session scope, host-key proof, expected count, preview and operator-controlled finalize |
| Finalized server-rendered config can still break data-plane connectivity despite semantic validation | The control plane cannot observe end-to-end Nebula health | Explicit finalize, per-host pre-import config backup, at-least-once config delivery and documented rollback |
| Unblocking a revoked imported Host reauthorizes its current management signing key and current Nebula certificate after peer rollout | The existing unblock API explicitly reauthorizes the imported identity | UI/API require an operator action; CA-scoped version bumps remove only the current fingerprint from every affected Network; all superseded certificates remain revoked |
| Upstream `slackhq/nebula` data-plane issues | Out of scope — report upstream | n/a |

## 7. References

- ADRs: 0001 (CA key storage), 0002 (per-operator CAs), 0003 (CA encryption), 0004 (agent authorization), 0008 (CA rotation), 0009 (scale & fuzz testing).
- Advisory: GHSA-339v-266x-79xr (host revocation not durable) — fixed in v0.3.7.
- Hardening issues: #179, #180, #181, #185, #186, #187, #188, #195, #196, #197, #203, #204.
- Follow-ups: #208 (offensive test bench), #209 (tooling baseline).
- Audit history & methodology: #178.
