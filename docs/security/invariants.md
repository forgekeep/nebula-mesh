# Security invariants

This document defines security properties that every implementation must
preserve. The threat model describes assets, boundaries, attacks, and residual
risks. These invariants define merge-blocking implementation rules.

Each invariant has a stable ID. Code changes that touch its scope must include
a negative regression test referencing that ID. Static analysis and review
support the test; they do not replace it.

## SEC-TENANT-001: actor-scoped resource access

### Rule

Every operator-facing read and mutation must derive its tenant scope from the
authenticated actor. A request parameter may narrow that scope but must never
broaden it.

- Non-admin object access must verify ownership through the complete resource
  chain before returning data or changing state.
- Collection queries must apply owner scope before filtering, pagination, or
  limits. Foreign filter IDs must not bypass that scope.
- Admin access is an explicit exception. A missing, disabled, or non-admin
  actor must fail closed.
- Cross-tenant failures must not return the foreign resource body.
- Events and managed webhook delivery require a known CA owner scope. Empty or
  unknown scope selects no managed recipients.
- Every new operator-facing GET route must be classified as owner-scoped,
  admin-only, or single-resource before it can pass tests.

### Current enforcement

- API and Web handlers use actor-aware CA, Network, and Host authorization.
  New Host IP suggestions require the same network access as creation; the
  requested prefix must belong to that network (`internal/web/host_available_ip_test.go`).
- Both operator-facing CA delete routes authorize the current active owner or
  admin in the transaction that checks references and deletes the CA.
- Both operator-facing host detail, block, delete, unblock, and both operator
  routers' host routes use the same store policy: check the current active
  actor and the host's own CA inside the transaction that reads, blocks,
  deletes, or reauthorizes. Only an active admin may bypass CA ownership. An
  active mesh import still prevents operator blocking, deletion, and unblock.
- Web IP suggestions use the authorized host's network and an exact configured
  CIDR. For non-admins the network must share the authorized CA and the
  address lookup is restricted to that CA.
- Operator-facing host deletion and unblock authorize inside their own
  transaction, so a request whose owner is disabled after bearer
  authentication cannot remove the host, blocklist its certificates, or
  reauthorize its enrollment. The trusted, operator-less
  `DeleteHostAndBlockCert` and `UnblockHost` remain available to internal
  callers only.
- SQL collection queries scope non-admins to CAs owned by the actor before
  applying caller-supplied filters and limits.
- The API route-classification test walks the live chi router, so a new GET
  route without a scoping decision fails CI.
- Both operator routers also classify individual host routes, including
  mutations. The route tests use an authenticated foreign operator, verify
  non-disclosure, and check that the host and config version are unchanged.
- Managed webhook subscriptions are selected by CA owner; the deployer-owned
  static webhook is intentionally global.
- Managed target resolution requires an active administrator owner before
  granting private delivery. Upgrades clear legacy private allowances on
  subscriptions owned by non-admins.
- Mobile profile and host DNS settings are read and replaced only after
  authorization through the owning Network and CA.

### Test anchors

- `internal/api/scoping_property_test.go`:
  `TestProtectedGETRoutesAreClassified` and `TestListEndpointsScopeToOwner`.
- `internal/api/scoping_boundary_test.go`: foreign filters and response-body
  non-disclosure.
- `internal/api/mobile_config_authz_test.go`: foreign mobile profile reads do
  not disclose settings and foreign writes do not mutate them.
- `internal/api/host_dns_test.go`: foreign host DNS reads do not disclose
  settings and foreign writes do not mutate them.
- `internal/web/restart_pending_test.go`: a non-owner cannot clear a foreign
  host's restart mark.
- `internal/web/network_host_dns_test.go`: a non-owner cannot change a foreign
  network's host DNS through the UI.
- `internal/web/tenant_scope_test.go`: Web read and mutation isolation.
- `internal/{api,web}/host_route_policy_test.go`: live route registration
  and denied foreign host reads/writes (with valid CSRF in the Web case).
- `internal/store/sqlite_host_operator_test.go`: shared host
  read/block/delete/unblock policy and no revocation-side effects on denial,
  plus refusal to delete or unblock an importing Host. API and Web adapter
  matrices live in each package's `host_operator_scope_test.go`.
- `internal/api/delete_host_after_disable_test.go`:
  `TestDeleteHost_SEC_TENANT_001_RejectsOwnerDisabledBeforeMutation` pauses a
  bearer-authenticated `DELETE /api/v1/hosts/{id}` at the mutation boundary,
  disables the owner, and requires a rejection with the host, its blocklist
  entry, the config version, and the audit log unchanged.
- `internal/api/unblock_host_after_disable_test.go` covers the same window for
  `POST /api/v1/hosts/{id}/unblock` and requires the host to stay blocked.
- `internal/web/delete_host_after_disable_test.go` covers the same window for
  the Web adapter with a live session and CSRF token.
- `internal/webhook/fanout_test.go`:
  `TestDispatcher_ManagedTargetsAreCAOwnerScopedAndStaticTargetIsGlobal`.

### Review checklist

1. Which authenticated actor and ownership chain authorize the operation?
2. Is owner scope applied before every request-controlled filter and limit?
3. Can a foreign identifier change state or appear in a response, event, or
   managed webhook?
4. Has every new operator-facing route received an explicit scope class?

## SEC-REPLAY-001: single-use proofs and atomic consumption

### Rule

Replay-sensitive credentials and proofs — enrollment tokens, poll nonces,
import challenges, and equivalent one-time values — must be purpose-, actor-,
and resource-scoped, TTL-bounded, and accepted at most once.

- Validation and consumption must form one atomic durable operation. Under
  concurrent submissions, exactly one request may succeed.
- A process restart must not reopen a still-valid replay window.
- Rotation, cancel, finalize, and revocation must invalidate outstanding proof
  state in the same transaction as the lifecycle change.
- Retry recovery may accept only an explicitly defined idempotent result for
  the exact prior payload. A payload conflict must remain a failure.

### Current enforcement

- Enrollment consumes a host-bound token in the same transaction that enrolls
  the Host; failed enrollment does not burn the token.
- Web re-enrollment checks the current operator, Host scope and status, signing
  CA status and validity window, and active owner in the transaction that
  replaces unused tokens and records the request. The token is returned only
  in the POST response.
- Host block and unblock delete unused enrollment tokens transactionally for
  ordinary and finalized imported Hosts. Imported-Host unblock still resumes
  the current identity without accepting a pre-block token for key replacement.
- Poll nonces are keyed by Host and stored in SQLite until expiry.
- Signed agent requests that carry data (`config-ack/{version}`,
  `runtime/{os}/{version}`, `restart-pending/{state}`) pass it in the path,
  which the proof covers; the body and query are not signed.
- Mesh import challenges bind the session, certificate fingerprint, signing
  key, and payload hash. Challenge use and Host registration are serialized.
- Mesh import token rotation and terminal state changes delete challenges
  transactionally.
- OIDC starts keep the expiring correlation state, PKCE verifier, and nonce
  in a protected browser cookie. Only a verified, eligible callback records
  a digest in the durable replay store. That proof can authorize at most
  one callback while the cookie is valid.

### Test anchors

- `internal/web/host_reenroll_test.go`: CSRF, disclosure, TTL, superseding,
  single use and Host eligibility for Web re-enrollment.
- `internal/store/sqlite_host_operator_test.go`: stale authority, a signing CA
  outside its validity window, and audit failures preserve the previous token
  and leave no issuance record (SEC-TENANT-001, SEC-PERSIST-001).
- `internal/store/sqlite_enroll_token_test.go`: rollback and concurrent
  exactly-once enrollment.
- `internal/api/firewall_render_test.go`:
  `TestEnroll_SEC_REPLAY_001_UnusableFirewallKeepsToken` refuses an unusable
  network policy before the token is consumed.
- `internal/api/unblock_imported_host_token_test.go`: block invalidates unused
  tokens, a pre-block token cannot replace imported-Host keys after unblock,
  and a fresh post-unblock token remains usable.
- `internal/store/sqlite_pop_nonces_test.go`: replay rejection, restart
  durability, tenant namespacing, and concurrent exactly-once acceptance.
- `internal/web/oidc_flow_test.go` checks the browser binding, expiry, and
  single-use authorization. `internal/store/sqlite_oidc_states_test.go`
  verifies that accepted proofs stay consumed across store restarts.
- `internal/api/agent_import_test.go`:
  `TestAgentImportChallengeExpiryReplayAndIdempotency`.
- `internal/api/agent_runtime_test.go`:
  `TestAgentRuntime_SEC_REPLAY_001_RejectsUnauthenticated` (unsigned,
  foreign-key, path-tampered, and replayed runtime reports) and
  `TestAgentRestartPending_SEC_REPLAY_001_RejectsUnauthenticated`.
- `internal/store/sqlite_mesh_import_test.go`: atomic rotation, challenge use,
  registration, cancel, and finalize coverage.

### Review checklist

1. What actor, purpose, resource, payload, and expiry does the proof bind?
2. Can validation race consumption or disappear on restart?
3. Which lifecycle changes revoke outstanding proofs, and are they atomic?
4. Does retry handling distinguish an exact replay from a conflicting payload?

## SEC-AUDIT-001: agent proof admission before durable audit

Agent proof failures must not create durable audit entries. A matching
fingerprint is not proof of identity, and a replay is not a fresh request.
Poll denials after signature, timestamp, and nonce admission may still be
audited. `internal/api/updates_signed_poll_audit_test.go` checks both cases
without changing the public response contract.

## SEC-REKEY-001: independent proof for host identity replacement

### Rule

A server-driven rekey must require possession of the current Nebula X25519
private key in addition to the Ed25519 poll proof before it releases a usable
enrollment credential. The poll signer alone must never be able to replace the
host's X25519 identity or its next Ed25519 signing key.

- Pending-rekey poll responses must not contain a plaintext enrollment token.
- The server seals the one-use token to the public key in the current host
  certificate. The agent opens it with the matching current `host.key`.
- Sealing uses a distinct rekey purpose. Wrong keys, malformed or tampered
  ciphertext, and ambiguous responses containing both plaintext and ciphertext
  must fail without changing host identity.
- Token TTL, host binding, keyed storage, superseding, and atomic single-use
  consumption remain governed by `SEC-REPLAY-001` and `SEC-CREDENTIAL-001`.
- Operator-issued enrollment tokens delivered outside the poll channel are
  unchanged. They are the recovery path when both current private keys are
  compromised; unattended rekey cannot evict an attacker with `host.key`.

### Current enforcement

- `CreateRekeyTokenIfPending` rechecks pending status and certificate identity
  in the replacement transaction. Polls may replace automatic offers, not
  unexpired manual tokens. Manual recovery supersedes either kind of token.
- `internal/api/updates.go` seals pending-rekey tokens to the current host
  certificate and never emits the plaintext rekey token.
- `internal/rekeytoken` provides the purpose-separated NaCl anonymous-box
  encoding used by server and agent.
- `internal/agent/poller.go` and `internal/agent/rekey_token.go` require the
  current X25519 private key before returning a rekey credential to the daemon.

### Test anchors

- `internal/api/rekey_manual_test.go`: both issuance orders, repeated polls,
  manual redemption, retry after expiry and stale polls after enrollment.
- `internal/api/rekey_lifecycle_test.go`:
  `TestRekey_SEC_REKEY_001_PollSignerCannotRedeemEncryptedToken` rejects
  ciphertext-as-token and wrong-key redemption without changing host state.
- `internal/agent/poller_rekey_test.go` covers successful decryption, wrong-key
  rejection, ambiguous credentials, and legacy-server compatibility.
- `internal/rekeytoken/token_test.go` covers round trip, wrong keys, tampering,
  and malformed input. `TestSeal_SEC_REKEY_001_RejectsLowOrderPublicKey` verifies
  that sealing to a low-order X25519 public key returns an error and no
  ciphertext.
- `tests/integration/e2e_edit_host_test.go`:
  `TestE2E_RenameHost_TriggersRekey` exercises encrypted token delivery and
  decryption through the live HTTP handler.

### Review checklist

1. Can a poll-only signer recover or redeem any rekey credential?
2. Does every decryption or parsing failure preserve the previous host keys?
3. Can a compatibility path reintroduce plaintext delivery or accept both
   plaintext and ciphertext from the same response?
4. Does compromise recovery use an independent operator-issued credential when
   the current X25519 private key is also compromised?

## SEC-CREDENTIAL-001: keyed persisted credential verifiers

### Rule

Persisted verifiers for operator API keys, operator sessions, enrollment
tokens, mesh-import tokens, and TOTP recovery codes must use a live,
purpose-separated keyed HMAC derived from the configured
`NEBULA_MGMT_MASTER_KEY`. A verifier must use the versioned canonical storage
format; unkeyed SHA-256 credential digests and caller-supplied verifiers must
not be accepted.

- Each credential family has a fixed purpose domain. The same plaintext in two
  families must not produce the same accepted verifier.
- The hasher must fail closed for absent, invalid, or destroyed key material.
  It must not fall back to an unkeyed digest.
- Credential migrations must invalidate legacy verifiers atomically. They must
  reject active collecting mesh imports before destructive writes and must not
  offer legacy read, dual-write, or downgrade compatibility.
- A server must verify that the configured master key decrypts existing CA
  material before applying the cutover or restoring an archive forward.
- Password bcrypt hashes, certificate fingerprints, payload commitments, and
  protocol MACs are outside this invariant unless they become persisted bearer
  credential verifiers.

### Current enforcement

- `internal/credentialhash` derives the credential root with HKDF-SHA-256 and
  produces versioned HMAC-SHA-256 digests for a closed purpose set.
- Runtime key loading builds the CA master and credential hasher from the same
  configured master material.
- SQLite raw-credential operations require a live hasher; migration 027 is the
  clean cutover boundary for legacy state.
- TOTP completion atomically replaces the pending session's keyed verifier
  with the verifier of a fresh bearer. Neither raw bearer is persisted.

### Test anchors

- `internal/credentialhash/hasher_test.go`:
  `TestDigest_SEC_CREDENTIAL_001_SeparatesMasterAndPurpose`,
  `TestDigest_SEC_CREDENTIAL_001_RejectsInvalidInput`, and
  `TestDigest_SEC_CREDENTIAL_001_DestroyDisablesDigest` prove separation and
  fail-closed behavior.
- `internal/cli/runtime_keys_test.go`:
  `TestLoadRuntimeKeys_SEC_CREDENTIAL_001BuildsCredentialHasher` and
  `TestLoadRuntimeKeys_SEC_CREDENTIAL_001RejectsInvalidMaterial` cover the
  shared master-key boundary.
- `internal/store/sqlite_credential_hmac_test.go`:
  `TestSQLiteStore_SEC_CREDENTIAL_001_RejectsRawCredentialOperationsWithoutLiveHasher`
  rejects missing and destroyed hasher use.
- `internal/store/migration_027_test.go` covers atomic refusal for collecting
  imports and master-key guard failures, legacy-verifier invalidation, and
  database rejection of unversioned verifiers.
- `internal/store/sqlite_totp_reset_test.go` covers atomic break-glass reset,
  rollback on audit failure, session revocation, and preservation of disabled
  operator status.
- `internal/store/sqlite_session_hash_test.go`:
  `TestPromoteOperatorSession_SEC_PERSIST_001_RotatesKeyedVerifier` rejects the
  pre-TOTP bearer and proves that only the new keyed verifier remains usable.

### Review checklist

1. Does every persisted bearer-credential path receive only raw input and a
   live purpose-separated hasher?
2. Can an absent, invalid, or destroyed hasher, or a legacy digest, reach a
   successful lookup or write?
3. Does the migration fail before writes for a collecting import or a
   non-matching master key?
4. Do negative regression tests name `SEC-CREDENTIAL-001` or the applicable
   lifecycle invariant?

## SEC-TOTP-001: encrypted operator TOTP seeds

### Rule

Every non-empty pending or enabled operator TOTP seed persisted in SQLite must
be authenticated ciphertext under the configured master key. Encryption must
use a fresh AES-256-GCM nonce and bind the storage purpose and operator ID as
associated data. Empty seeds remain empty.

- After cutover, a missing or wrong master key, unknown format, malformed
  ciphertext, or failed authentication must not expose a seed or permit TOTP
  verification.
- The legacy plaintext cutover must encrypt all non-empty seeds and record its
  migration marker in one transaction. Any failure must leave the prior rows
  and marker unchanged.
- Once migrated, the database must reject plaintext TOTP writes. There is no
  plaintext read fallback or downgrade compatibility.
- Backup and restore continue to require the same out-of-band master key;
  archive passphrase encryption is a separate option.
- Before migration, an unencrypted backup containing plaintext TOTP seeds must
  be refused. An encrypted archive remains available for recovery.

### Current enforcement

- `SQLiteStore` seals on `SetOperatorTOTP` and authenticates on every operator
  scan. Migration 029 transforms legacy rows transactionally, installs format
  triggers, and validates encrypted rows on every `Migrate` call.
- Server, init, restore, and recovery CLI paths supply the configured master
  key before opening and migrating the store.
- `OpsBackup` refuses an archive without a passphrase when a pre-migration
  database still has TOTP seeds.
- A legacy database with TOTP seeds but no CA has no authenticated record of
  its former master key. Its first migration uses the configured key; operators
  must supply the same key they used before upgrade.

### Test anchors

- `internal/store/migration_029_test.go` covers enabled and pending legacy
  seeds, missing master and SQL-failure rollback, repeat migration, wrong-key
  startup, ciphertext swap rejection, and plaintext-write rejection.
- `internal/web/totp_test.go` covers TOTP enrollment and login through the
  unchanged operator-facing workflow.
- `internal/cli/ops_backup_test.go`:
  `TestOpsBackup_SEC_TOTP_001_RefusesPlainArchiveBeforeSeedMigration` covers
  the pre-migration backup guard.

### Review checklist

1. Does any operator write bypass authenticated encryption or cleartext
   rejection, including pending enrollment and reset paths?
2. Do reads fail closed under missing or mismatched key material and copied or
   corrupted ciphertext?
3. Does a failed migration preserve every row and its marker for a safe retry?

## SEC-SECRET-001: mutable cryptographic secret ingress

### Rule

Application code must keep explicitly destructible cryptographic material —
private keys, key-decryption passphrases, seeds, and equivalent plaintext — out
of immutable or unbounded representations. Authentication tokens and ordinary
login passwords require separate lifecycle invariants; this rule does not claim
that the current HTTP authentication stack can zeroize them.

For server and CLI ingress:

- Reject disallowed transport, authentication, and authorization before
  reading a secret-bearing body.
- Do not put plaintext secrets in JSON fields, URLs, command-line arguments,
  Go `string` values, logs, audit records, or error messages.
- Read secrets through globally bounded bodies and per-field limits into
  application-owned `[]byte` buffers. Reject missing, duplicate, unknown,
  malformed, and oversized input.
- Do not use `ParseForm`, `ParseMultipartForm`, `FormValue`, or equivalent APIs
  on secret-bearing fields: they retain extra strings, buffers, or temporary
  files outside the explicit secret lifecycle.
- Zeroize every application-owned mutable secret buffer after its last use on
  both success and error paths. A caller that transfers a buffer to a callee
  must define which layer consumes and zeroizes it.
- Do not follow redirects when a client uploads a secret to a selected origin.

Zeroization is best effort within the Go process. It does not claim control of
kernel, TLS stack, garbage collector, or network-device buffers. This limitation
does not permit avoidable application-level copies.

### Current enforcement

- Persisted CA keys are decrypted inside PKI. Enrollment, renewal and mobile
  bundles receive only the signed certificate and public issuer; the credential
  cutover and restore receive only a verification result. PKI clears its owned
  mutable buffers before either operation returns, including on errors.
- API CA import accepts bounded `multipart/form-data`, rejects JSON and
  malformed field sets, and zeroizes private-key and passphrase buffers.
- CLI CA import decrypts locally, sends a mutable multipart buffer, refuses
  redirects, and zeroizes key, passphrase, and request buffers.
- CLI backup and restore reject passphrases in arguments. With
  `--passphrase-stdin`, they read bounded non-terminal input and clear the
  owned passphrase buffer on success and failure.
- Web CA import validates CSRF without populating `Request.MultipartForm` or
  `PostForm`, restores a bounded body for streaming handler parsing, and
  zeroizes both middleware and handler secret buffers.


### Test anchors

- `internal/pki/resolver_boundary_test.go`: the resolver cannot export a
  decrypted manager, and owned key bytes are cleared on success and error.
- `internal/api/cas_test.go`: JSON rejection, fail-closed multipart parsing,
  transport-before-body, and importer-buffer zeroization.
- `internal/cli/ca_test.go`: local encrypted-key handling and redirect refusal.
- `internal/web/csrf_test.go`:
  `TestCSRF_POST_MultipartSecretFieldsRemainStreamable`.
- `internal/web/cas_test.go`:
  `TestCAImport_WebDoesNotRetainSecretFormCopies` and Web transport/body-limit
  coverage.
- `internal/cli/ops_backup_test.go`: restore stops on a failed verifier before
  replacing the database.
- `cmd/nebula-mgmt/ops_backup_test.go`: backup and restore reject the old
  argument without echoing its value, reject empty and oversized input, and
  preserve the exact stdin bytes for an encrypted round trip.

### Review checklist

When a change touches secret ingress, verify:

1. Which exact buffers contain plaintext at every layer?
2. Which layer owns and zeroizes each buffer?
3. Can parsing, logging, errors, redirects, retries, or audit create another
   copy?
4. Are transport and identity checks executed before the first body read?
5. Do negative tests prove rejection and cleanup, rather than only a successful
   round trip?

Migration 029 scans legacy TOTP seeds into owned byte buffers and wipes them
after encryption or rollback. `internal/store/migration_029_test.go`:
`TestMigration029_SEC_PERSIST_001_SQLFailureRollsBackEverySeed` verifies
`SEC-SECRET-001` buffer cleanup on the failure path.

## SEC-BOOTSTRAP-001: confidential bootstrap credential output

### Rule

Packaged bootstrap instructions must not issue administrator credentials during
normal initialization. Explicit issuance never prints a key to a pipe or log.

- The management package must invoke `nebula-mgmt init` directly, without a
  logging pipeline or output redirection.
- Explicit headless issuance must create its destination
  atomically with mode `0600` in a directory owned by the intended
  administrator. A predictable path in a shared temporary directory is never
  an accepted substitute.

### Current enforcement

- `nebula-mgmt init` creates no API key. `ops mint-admin-key` delivers the key
  to a TTY or, on Unix, a new private file; it does not overwrite output.
- `deploy/packaging/postinstall-mgmt.sh` contains no bootstrap log file.

### Test anchors

- `internal/releaseconfig/package_security_test.go`:
  `TestPostinstallMgmt_SEC_BOOTSTRAP_001_DoesNotPersistAdminKeyInSharedFile`
  rejects shared-file capture and preserves direct initialization;
  `TestPackagedServerExample_SEC_BOOTSTRAP_001_RequiresExplicitAPIKeyIssuance`
  checks the shipped example's instructions.
- CLI tests cover init without issuance and explicit issuance refusal for a
  pipe, a shared directory, and an existing file. On Unix,
  `TestAdminBootstrap_SEC_BOOTSTRAP_001_ExplicitKeyAuthenticates` follows
  initialization and explicit file issuance through to authenticated API use.

### Review checklist

1. Which process receives bootstrap credential output?
2. Can a pipeline, redirect, log, or restrictive-umask assumption create a
   readable credential copy?
3. Does the negative test reject a return to shared-file persistence?

## SEC-PACKAGE-001: private authenticated package staging

### Rule

Privileged package installation must use a unique directory inaccessible to
unprivileged users and authenticate the downloaded artifact before invoking
the package manager. A pre-existing file or an HTTP 304 response must never
authorize package installation.

- Both Ansible roles must create a mode-`0700` temporary directory as the
  privileged executor and download with mode `0600`.
- The expected SHA-256 digest must come from the release `checksums.txt` over
  the configured HTTPS release channel. Exactly one line must match the
  selected package name; a missing or ambiguous checksum fails closed.
- `apt` and `dnf` must receive the same verified path inside the private
  directory. Predictable role-specific paths directly under `/tmp` are
  forbidden.
- Cleanup must not replace verification with a force-download-only workaround.

### Current enforcement

- `deploy/ansible/roles/nebula_mgmt/tasks/main.yml` and
  `deploy/ansible/roles/nebula_agent/tasks/main.yml` retrieve the release
  checksum manifest, require one matching digest, download into a private
  temporary directory, and remove that directory in an `always` block.

### Test anchors

- `internal/releaseconfig/package_security_test.go`:
  `TestAnsibleRoles_SEC_PACKAGE_001_StageAndVerifyPackagesPrivately` rejects
  predictable temporary paths, missing digests, public staging, and installer
  paths that bypass the verified download.

### Review checklist

1. Can an unprivileged user create or replace the destination before or after
   verification?
2. Does checksum retrieval, selection, or validation fail closed?
3. Do both package-manager branches install the exact verified artifact?
4. Does the negative test reject a force-download-only regression?

## SEC-DIAGNOSTIC-001: CLI unclassified argument diagnostics

### Rule

When a CLI rejects an unclassified command word or positional operand, its
diagnostic must describe the error category without copying the supplied value.
It must retain the configured help hint and, for operands after flags, explain
that later flags were ignored.

Recognizer-based redaction is insufficient: arbitrary passwords, API keys,
passphrases, and legacy enrollment tokens may not match a known prefix or
format. The rule is limited to rejected unclassified CLI input; it does not
define credential lifecycle or zeroization requirements.

### Current enforcement

- `internal/cliargs.Guard` reports an unknown command or unexpected positional
  argument by category and retains the binary-specific usage hint without
  interpolating the input value.

### Test anchors

- `internal/cliargs/cliargs_test.go`:
  `TestUnclassifiedArgumentsAreNeverEchoed` covers password-like, API-key-like,
  legacy-token, `nme_`, and `nmi_` values in both guard paths.
- `cmd/nebula-agent/main_test.go`:
  `TestRun_UnknownSubcommandDoesNotEchoUnclassifiedInput` proves errors and
  CLI stdout/stderr do not disclose those values.
- `cmd/nebula-mgmt/main_test.go`:
  `TestManagementCLI_SEC_DIAGNOSTIC_001_DoesNotEchoUnclassifiedInput` covers
  API-key-like subcommands and password-like positional operands.

### Review checklist

When changing rejected CLI argument diagnostics, verify:

1. Does every unclassified command-word or operand error omit its value?
2. Do negative tests cover values that no existing secret recognizer would
   identify?
3. Do the diagnostic category, ignored-flags explanation, and help hint remain
   actionable?

## SEC-BOOTSTRAP-002: agent bootstrap secrets stay out of argv

The agent accepts enrollment and mesh-import credentials only via `--token-file`.
Linux provisioning examples must pass only the path, restrict file access to the
account running the agent, and remove transient copies when no longer needed.
The agent must reject the old literal flag without echoing its value.

- `cmd/nebula-agent/main.go`: both bootstrap entry points read bounded file input.
- `cmd/nebula-agent/main_test.go`: `TestRun_RejectsLiteralBootstrapToken` covers
  both entry points and both literal flag forms without accessing a server.
- `cmd/nebula-agent/enroll_test.go`: `TestEnrollSubcommand_WritesFiles` verifies
  file-based enrollment reaches the test server and creates the enrollment files.

## SEC-CLI-001: operator credentials stay out of argv

Remote `nebula-mgmt` commands accept operator API keys through `--api-key-file`
only. `user create` accepts its password through `--password-file` only.
Reject literal flags without echoing their values or initiating a request.
Inputs are bounded, private regular files owned by the CLI user. Do not
silently fall back to argv or environment variables.

- `cmd/nebula-mgmt/main_test.go` checks rejection before network I/O.
- `cmd/nebula-mgmt/credentials_unix_test.go` checks file validation and exact
  credential delivery to the API without putting secret values in argv.

## SEC-AVAIL-001: bound retained management connections

The management listener keeps at most 256 idle HTTP connections across clients,
independent of source IP or authentication. When the budget fills, close the
oldest idle connection; active and hijacked connections are not part of the
budget. Keep the existing handshake/header and request timeouts. The budget
does not replace edge controls for active connections or handshake floods.

`internal/cli/idle_connections_test.go` checks eviction, state transitions,
and release of the underlying TLS socket.

## SEC-AVAIL-002: derive rate-limit identity from trusted proxy hops

Use the socket peer unless forwarded addresses are enabled and the peer is
trusted. Walk `X-Forwarded-For` from right to left, skipping only configured
proxy addresses and stopping at the first untrusted address. Implicit loopback
trust applies only to the socket peer. A malformed trusted suffix or a chain
with no client address falls back to the socket peer. Ignore everything left of
the first untrusted address. The per-IP API budget rejects before downstream
authentication and request handlers.

`internal/ratelimit/limiter_test.go` checks the proxy trust boundary.
`internal/api/rate_limit_test.go` checks refusal before downstream work and
continued admission for a client with quota.

## SEC-PERSIST-001: atomic durable security state

### Rule

Security-relevant state must be authoritative in durable storage and change as
one atomic unit. Errors, conflicts, cancellation, and process restart must not
leave a weaker or partially applied security state.

- Multi-row security transitions must use one transaction and roll back every
  write, including cleanup rows, version changes, and audit-visible state.
- Certificate issuance and credential minting must re-read durable revocation
  and owner status at the point of authorization. Cached or caller-supplied
  state cannot override it.
- TOTP and recovery code checks reserve a slot from the same atomic,
  per-operator budget before verification. A fresh password login or a change
  of client IP does not reset that budget.
- A failed transition must preserve the last valid state. Partial data must not
  become externally visible or usable for authorization.
- A retired CA cannot issue host certificates. Issuance checks the issuer at
  signing and again in the certificate write transaction. Retirement does not
  revoke certificates already issued, and rotation alone does not retire a CA.
- Security migrations must be repeatable, preserve constraints, and fail
  loudly when legacy data cannot be transformed safely.

### Current enforcement

- Enrollment, revocation, token rotation, and mesh import lifecycle changes use
  transactional SQLite store methods.
- Enrollment compares the certificate-bound Host identity read for signing with
  the durable row inside its consume transaction. If a concurrent edit changed
  `Name`, `NebulaIPs`, `Groups`, or `UnsafeNetworks`, the transaction retains
  `pending_rekey` so the signed stale certificate cannot settle the newer
  identity.
- Renewal and operator re-signing compare the identity carried in the signed
  certificate with the durable row in the certificate write transaction, and
  refuse the write when they differ. A denied renewal delivers no certificate
  and answers from the reloaded host state, so a removed group cannot gain a
  fresh validity window.
- Token-based re-enrollment revokes unexpired predecessor certificates by
  their issuing CAs and clears the previous poll overlap. Revocations, peer
  configuration versions, token consumption, and the replacement commit in one
  transaction. Same-key renewal still uses its normal overlap.
- Mesh import finalize applies Host state, firewall, blocklist, version, and
  challenge cleanup in one transaction with revision and scope checks. The API
  and Web refuse to finalize without structural agreement on normalized inbound
  and outbound firewall rules across the imported hosts. Finalize requires the
  operator to supply the current CA blocklist from a trusted source outside the
  import, even when empty. The transaction requires exact set agreement with
  the persisted host snapshots; agreement among snapshots is not authority.
  Finalize also requires independent source CA issuance records: current
  fingerprints must match the imported host set one-to-one, and all other
  unexpired certificates are revoked under the source CA in the same
  transaction. `tests/integration/e2e_mesh_import_test.go` checks refusal without
  those records and verifies the generated peer blocklist with Nebula’s
  certificate verifier. The server cannot infer missing records, including for
  already finalized imports.
- Host updates persist Host fields and reset `config_version` in the same
  transaction, so a failed update preserves both the previous firewall state
  and its published version.
- The agent validates every CA certificate in a rotation bundle before writing
  the returned host certificate, CA file, or configuration. Valid two-root
  bundles allow the `pki.blocklist` update to reach disk; malformed bundles
  leave the prior files untouched.
- During agent CA overlap, the poll response and rendered configuration use
  revocations from the host's CA and the active same-owner successor in its
  trust bundle, plus the existing legacy unscoped entries. A successor
  revocation invalidates predecessor peer configs in the same transaction.
  Migration `036_redeliver_rotation_config.up.sql` refreshes existing overlaps.
  Migration `038_redeliver_relay_config.up.sql` advances only networks
  containing an existing managed standalone relay with a configured endpoint.
  That distinct network generation makes the relay's next poll receive
  `lighthouse.advertise_addrs` and prevents a delayed acknowledgement of the
  previous generation from marking it current. Host versions, pending
  acknowledgement state, and unrelated networks are preserved; other agents in
  an affected network may re-fetch unchanged YAML.
- Block and delete add every unexpired host certificate fingerprint to its
  issuer CA's blocklist before changing or deleting the host. Certificate
  history, blocklist rows, and config-version bumps commit in one transaction.
- The host detail page distinguishes a server-recorded block from peer
  enforcement. Configuration acknowledgement is agent delivery evidence only;
  legacy delivery bookkeeping, stale/offline peers, and mobile bundles do not
  count as a current acknowledgement or confirmed enforcement.
- Mobile bundle regeneration revokes superseded certificates and renders the
  replacement bundle from that same blocklist inside the issuance transaction.
  A render failure rolls back both the certificate issuance and revocation.
  Agent-managed renewal retains its poll overlap behavior.
- A stored network firewall policy that has no faithful rendering is an error,
  never the baseline, which would lift its outbound restrictions. A poll then
  delivers no config and records no version, so the host keeps its last one;
  enrollment is refused before the token is consumed, and a mobile bundle before
  a certificate is issued. The networks page shows the error.
- Revocations do not depend on the rendering of a config. A poll without one
  still carries the blocklist, and the agent adds the missing fingerprints to
  the config on disk, without removing any. It marks the pending reload on disk
  before it writes the config, so neither a failed reload nor an agent restart
  leaves Nebula on the old blocklist. The server defers a rekey offer that the
  enrollment would refuse, because the agent handles it before the blocklist.
  Agents without this support still receive revocations only inside a config.
- Unblocking an ordinary host preserves revoked certificate fingerprints,
  clears the old enrollment identity and unused tokens, and requires fresh enrollment. A
  finalized mesh-import host may resume with its current identity after an
  explicit unblock. Historical certificates remain revoked.
- Migration `032_revoked_host_certificates.up.sql` backfills retained history
  for hosts already marked blocked before startup proceeds. Certificate rows
  cascade on host deletion, so history deleted by earlier releases cannot be
  recovered by this migration.
- Every certificate-signing path re-checks blocked Host and disabled owning
  Operator state from the store.
- OIDC callbacks refuse disabled Operators before creating a session. Operator
  enable deletes any sessions inserted while disabled in the same transaction
  that restores active status, so those sessions cannot become valid later.
- Automatic OIDC offboarding scopes revocation to the authenticated issuer
  and subject. Operator disable, deletion of sessions, API key revocation,
  audit, and authenticated-event consumption commit in one transaction.
- OIDC provisioning binds operators to issuer and subject. A username collision
  with a different account allocates a unique username; username equality never
  links accounts or prevents first-time provisioning.
- OIDC email allowlists compare ASCII addresses without regard to case.
  An address containing non-ASCII characters must match exactly before it
  can authorize OIDC provisioning or session creation.
- TOTP completion replaces the pending session verifier, state, and expiry in
  one conditional update. The pre-TOTP bearer cannot resolve afterward, and
  duplicate session cookies are rejected instead of selecting an ambiguous
  identity.
- Mobile bundle generation reads the durable CA blocklist and current enrolled
  relay inventory. Its final transaction rechecks the certificate identity,
  Host and owner status, revokes superseded credentials, and renders the
  bundle against the blocklist it commits.
- Network and host creation resolves the CA ID to the server default CA when
  the caller omits `ca_id`, ensuring a non-empty value persists. The startup
  invariant `CountEmptyCAIDRows` (serve.go:134-140) rejects any empty `ca_id`
  rows in the networks, hosts, certificates, or blocklist tables.
- Migration tests exercise upgrade, repeated migrate, rollback, and foreign-key
  enforcement.
- The store opens every connection in SQLite's defensive mode (`_defensive=1` in
  the DSN, `internal/store/sqlite.go`). `PRAGMA writable_schema`, `PRAGMA
  schema_version=N` and `PRAGMA journal_mode=OFF` are ignored or refused by the
  engine, as are direct writes to `sqlite_schema` and to a virtual table's
  shadow tables, so a statement that means to corrupt the file holding CA
  records, hosts and enrollment state cannot reach those routes. This is
  hardening against deliberate corruption, not a sandbox: ordinary DDL still
  runs, the mode is a property of the connection and not of the file, and a
  second handle opened without the parameter is unrestricted — which is why
  `NewSQLiteStore` is the only production open site. The backup snapshot runs on
  the store's own handle (`internal/cli/ops_backup.go:49`) and inherits it;
  `VACUUM INTO` is unaffected.
- `NewSQLiteStore` turns on the driver's strict pragmas (`sqlite.StrictPragmas`)
  before it opens a connection. The query string of `db_path` reaches the
  driver, which runs a `_pragma` value as SQL text; with the switch on, a value
  holding more than one statement fails the open with `ErrMultiStatementPragma`
  before any DSN parameter is applied. This narrows a configured `_pragma` to
  the one PRAGMA it names and nothing more: a single PRAGMA can still change the
  database file, and the file name stays the configuration's to choose. The
  switch is process-wide, so it covers every connection opened afterwards.

### Test anchors

- `internal/store/sqlite_mesh_import_test.go`:
  `TestFinalizeMeshImportRollsBackAllWrites` and
  `TestFinalizeMeshImportRollsBackChallengeCleanup`. The operator blocklist
  requirement is exercised by `TestFinalizeMeshImport_SEC_PERSIST_001_RequiresOperatorBlocklist`
  and the API and Web finalize tests.
- `internal/meshimport/reconcile_test.go`:
  `TestReconcileFirewall_SEC_PERSIST_001_RequiresAgreement` ensures divergent
  rules block finalization without selecting any host's policy.
- `internal/api/durable_revocation_test.go`: blocked Host and disabled owner
  prevent enrollment, renewal, re-enrollment, and mobile bundle issuance.
- `internal/api/firewall_render_test.go`:
  `TestPoll_SEC_PERSIST_001_UnusableFirewallKeepsLastConfig` delivers no config
  for a policy that cannot be rendered but still sends the blocklist, without a
  rekey offer, and delivers config and offer after the correction.
- `internal/agent/revocations_test.go`:
  `TestPoll_SEC_PERSIST_001_RevocationsReachTheLastConfig` adds the blocklist to
  the last config and changes nothing else, and
  `TestPoll_SEC_PERSIST_001_RevocationReloadIsRetried` and
  `TestPoll_SEC_PERSIST_001_RevocationReloadSurvivesARestart` cover a reload that
  fails and one that an agent restart interrupts.
- `internal/web/revocation_progress_test.go`: a recorded block is not displayed
  as peer enforcement, and a legacy or stale configuration version cannot be
  displayed as a current acknowledgement.
- `internal/web/oidc_operator_session_reactivation_test.go`:
  `TestOIDCOperatorSession_SEC_PERSIST_001_CannotReviveAfterReenable` rejects
  disabled-operator callbacks and deletes dormant sessions on enable.
- `internal/web/oidc_offboarding_test.go` rejects untrusted, out-of-scope,
  expired and replayed revocation events, and checks that loss of a group
  revokes both browser and API access. `internal/store/sqlite_oidc_offboarding_test.go`
  proves audit failure rolls the revocation and event consumption back together.
- `internal/web/oidc_username_preclaim_test.go`:
  `TestOIDCUsernamePreclaim_SEC_PERSIST_001_DoesNotBlockOrLinkFirstAdmin`
  proves that a local username reservation neither blocks nor captures an OIDC
  administrator identity.
- `internal/web/oidc_test.go`: `TestOIDC_IsAllowed` rejects
  Unicode case-fold equivalence in the email allowlist.
- `internal/web/session_fixation_test.go` rejects sibling-injected duplicate
  session cookies and proves that TOTP completion revokes the pre-TOTP bearer
  before authenticating only the rotated bearer.
- `internal/store/sqlite_session_hash_test.go`:
  `TestPromoteOperatorSession_SEC_PERSIST_001_RotatesKeyedVerifier` covers the
  atomic verifier/state transition and rejection of repeat promotion.
- `tests/integration/nebula_revocation_test.go`: real Nebula engines on local
  UDP confirm tunnel removal and handshake rejection for multiple certificate
  generations after server revocation and a CA trust-overlap reload. A reload
  error and existing/renewed allowed peers are independent controls. This is
  integration evidence, not per-peer attestation in deployed meshes.
- `internal/agent/poller_ca_bundle_test.go`:
  `TestPollerRejectsInvalidRotationCABundleBeforeWriting` preserves all update
  files on malformed bundles; `TestPollerAppliesRotationCABundleAndBlocklistConfig`
  covers delivery of the blocklist with a valid bundle.
- `internal/store/sqlite_test.go` covers the stale-identity renewal refusal;
  `internal/api/updates_denied_renewal_test.go` covers the poll response.
- `internal/api/updates_test.go` checks both revocation scopes in the poll and
  rendered config, with foreign CA entries excluded.
  `internal/store/sqlite_blocklist_version_test.go` verifies one-time
  configuration redelivery on upgrade. `internal/store/migration_038_test.go`
  covers affected and unrelated networks, one-time network version advance from
  an acknowledged nonzero version, a late acknowledgement leaving the new generation due,
  untouched host versions and pending acknowledgements, restart idempotency,
  and the no-op down migration.
- `internal/store/sqlite_host_revocation_test.go` covers historical
  certificates on block, delete, and re-enrollment, CA-scoped delivery, version
  bumps, rollback of a failed replacement, migration backfill, and rejection of
  late certificate writes.
- `internal/api/hosts_reenroll_test.go`: the rendered peer blocklist makes
  Nebula's certificate verifier reject the predecessor and accept its replacement.
- `internal/mobilebundle/mobile_profile_test.go`:
  `TestBuild_SEC_PERSIST_001IncludesCurrentBlocklistAndEnrolledRelays` and
  `TestBuild_SEC_PERSIST_001InvalidSettingsDoNotEnrollOrRotateCertificate`,
  `TestBuild_SEC_PERSIST_001UnusableFirewallKeepsTheCertificate`,
  `TestBuild_SEC_PERSIST_001RegenerationRevokesPreviousCertificates`, and
  `TestBuild_SEC_PERSIST_001ConcurrentBlockCannotBeUndone` cover bundle
  rendering, rollback, and concurrent revocation. The stale-identity test
  verifies that a concurrent host edit leaves the prior issuance intact.
- `internal/store/sqlite_mobile_certificate_test.go`: the certificate write
  rejects blocked Hosts and disabled owners and rolls back revocations on
  render failure.
- `internal/store/sqlite_enroll_token_test.go`:
  `TestConsumeTokenAndEnrollHost_NoBurnOnEnrollFailure`,
  `TestConsumeTokenAndEnrollHostWithProfile_SEC_PERSIST_001_PreservesRekeyAfterIdentityChange`,
  `TestConsumeTokenAndEnrollHostWithProfile_SEC_PERSIST_001_PreservesRekeyAfterUnsafeNetworksChange`, and
  `TestSQLiteStore_SEC_PERSIST_001_ConcurrentEnrollmentUpdateAndRead` cover
  transactional enrollment and mixed concurrent load on a file-backed store.
- `internal/store/sqlite_update_host_atomic_test.go`:
  `TestUpdateHost_ResetsConfigVersion` and
  `TestUpdateHost_SECPERSIST001_RollbackIsAtomic`.
- `internal/api/networks_test.go`:
  `TestCreateNetwork_SEC_PERSIST_001_OmittingCAIDResolvesDefaultAndPersistsNonEmpty`
  verifies that omitting `ca_id` resolves to the default CA and persists a
  non-empty value, and `TestCreateNetwork_NoDefaultCA_RejectsEmptyCAID` verifies
  rejection when no default CA is configured.
- `internal/store/migration_023_test.go`, `migration_024_test.go`, and
  `migration_pinned_conn_test.go`: migration repeatability and constraints.
- `internal/store/sqlite_defensive_test.go`:
  `TestNewSQLiteStore_SEC_PERSIST_001_DefensiveModeProtectsSchema` pins that a
  schema-version write is ignored and a direct `sqlite_schema` delete is refused
  on a store connection (both succeed without the flag, so it fails if the DSN
  parameter is dropped);
  `TestNewSQLiteStore_DefensiveModeKeepsStoreOperational` pins that migrations,
  ordinary writes and the `VACUUM INTO` snapshot still work under it.
- `internal/store/sqlite_strict_pragmas_test.go`:
  `TestNewSQLiteStore_SEC_PERSIST_001_RejectsMultiStatementPragma` pins that a
  `db_path` carrying a multi-statement `_pragma` fails the open and its trailing
  `ATTACH` does not create the side database (without the switch the open
  succeeds and the file appears);
  `TestNewSQLiteStore_StrictPragmasKeepsStoreOperational` pins that an ordinary
  open still succeeds with WAL in effect.

### Review checklist

1. Which rows form the security transition, and are all writes transactional?
2. What remains after each error or conflict path?
3. Is revocation and owner status read from durable storage at the final
   authorization point?
4. Can restart, migration, retry, or concurrent mutation expose partial state?
