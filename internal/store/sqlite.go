package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"time"

	"github.com/forgekeep/nebula-mesh/internal/credentialhash"
	"github.com/forgekeep/nebula-mesh/internal/keystore"
	"github.com/forgekeep/nebula-mesh/internal/models"
	"github.com/forgekeep/nebula-mesh/internal/store/migrations"

	"modernc.org/sqlite" // also registers the database/sql driver
)

var (
	ErrNotFound                       = errors.New("not found")
	ErrTokenUsed                      = errors.New("token already used")
	ErrTokenExpired                   = errors.New("token expired")
	ErrDuplicateEntry                 = errors.New("duplicate entry")
	ErrRekeyAlreadyPending            = errors.New("rekey already pending")
	ErrReplayedNonce                  = errors.New("replayed nonce")
	ErrIPTaken                        = errors.New("nebula ip already assigned in network")
	ErrTOTPReplayed                   = errors.New("totp timestep already used")
	ErrMeshImportInProgress           = errors.New("mesh import collection in progress")
	ErrMeshImportNotCollecting        = errors.New("mesh import is not collecting")
	ErrMeshImportTokenExpired         = errors.New("mesh import token expired")
	ErrMeshImportChallengeExpired     = errors.New("mesh import challenge expired")
	ErrMeshImportChallengeLimit       = errors.New("mesh import challenge limit reached")
	ErrMeshImportChallengeUsed        = errors.New("mesh import challenge already used")
	ErrMeshImportChallengeMismatch    = errors.New("mesh import challenge does not match registration")
	ErrMeshImportSigningKeyConflict   = errors.New("certificate fingerprint is bound to another signing key")
	ErrMeshImportPayloadConflict      = errors.New("certificate fingerprint is bound to another snapshot payload")
	ErrConfigAckUnsupported           = errors.New("config acknowledgement is not supported by this host")
	ErrConfigVersionMismatch          = errors.New("config acknowledgement version does not match pending delivery")
	ErrHostNotEnrolled                = errors.New("host is not enrolled")
	ErrIssuanceNotAllowed             = errors.New("certificate issuance is not allowed")
	ErrMeshImportExpectedHostsReached = errors.New("mesh import expected host count reached")
	ErrMeshImportScopeInvalid         = errors.New("mesh import scope is invalid")
	ErrMeshImportConflict             = errors.New("mesh import changed since preview")
	ErrMeshImportBlocklistInvalid     = errors.New("trusted_blocklist must be a JSON array of certificate fingerprints; use [] only if no certificates are revoked")
	ErrMeshImportBlocklistMismatch    = errors.New("the trusted CA blocklist does not match the host snapshots; reconcile revocations before finalizing")
	ErrMeshImportCertificatesInvalid  = errors.New("trusted_certificates must contain current and other_unexpired arrays of distinct certificate fingerprints")
	ErrMeshImportCertificatesMismatch = errors.New("current certificates in the trusted source CA inventory do not match the host snapshots")
	ErrCredentialHasherUnavailable    = errors.New("credential hasher unavailable")
	ErrCredentialCutoverBlocked       = errors.New("credential cutover blocked by a collecting mesh import")
	ErrCredentialCutoverGuardMissing  = errors.New("credential cutover master-key guard unavailable")
)

// SQLiteStore implements Store using SQLite.
type SQLiteStore struct {
	db                     *sql.DB
	hasher                 *credentialhash.Hasher
	totpCipher             totpSecretCipher
	credentialCutoverGuard func(context.Context, *SQLiteStore) error
}

// SQLiteStoreOption configures a SQLiteStore.
type SQLiteStoreOption func(*SQLiteStore)

// WithCredentialHasher configures the HMAC boundary for persisted credentials.
func WithCredentialHasher(hasher *credentialhash.Hasher) SQLiteStoreOption {
	return func(store *SQLiteStore) {
		store.hasher = hasher
	}
}

// WithTOTPSecretMaster provides the master key used to encrypt operator TOTP
// seeds. Without it, stores reject non-empty TOTP reads and writes.
func WithTOTPSecretMaster(master *keystore.Master) SQLiteStoreOption {
	return func(store *SQLiteStore) {
		if master == nil {
			store.totpCipher = nil
			return
		}
		store.totpCipher = master
	}
}

// WithCredentialCutoverGuard verifies that the configured master key can
// decrypt persisted CA material before migration 027 destroys legacy
// credential verifiers.
func WithCredentialCutoverGuard(guard func(context.Context, *SQLiteStore) error) SQLiteStoreOption {
	return func(store *SQLiteStore) {
		store.credentialCutoverGuard = guard
	}
}

// NewSQLiteStore opens a SQLite database at the given path.
// Use ":memory:" for in-memory database.
func NewSQLiteStore(dbPath string, options ...SQLiteStoreOption) (*SQLiteStore, error) {
	// Pragmas are passed via the modernc.org/sqlite DSN `_pragma=` form so
	// they are applied on EVERY new pool connection, not just the first
	// one that happens to serve a `db.Exec("PRAGMA ...")` call. This
	// matters most for busy_timeout: without it the loser of a lock-
	// upgrade contention returns SQLITE_BUSY immediately (default 0ms),
	// and conditional-insert idioms like SeedInitialAdminOperator's
	// `WHERE NOT EXISTS (SELECT 1 FROM operators)` only deliver their
	// silent-no-op contract if the loser actually waits for the winner's
	// commit. 5000ms is long enough to absorb realistic bootstrap and
	// migration contention without masking real deadlocks.
	dsn := dbPath
	pragmas := []string{
		"busy_timeout(5000)",
		"foreign_keys(on)",
		"journal_mode(WAL)",
	}
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	// Defensive mode has no PRAGMA equivalent, so the DSN is the only way to
	// reach SQLITE_DBCONFIG_DEFENSIVE; the driver sets it immediately after
	// sqlite3_open_v2, before the `_pragma=` list and before any statement of
	// ours. It closes the SQL routes that deliberately corrupt the file
	// holding CA records, hosts and enrollment state (#354, SEC-PERSIST-001).
	// The driver rejects _defensive together with _journal_mode=OFF; we set
	// WAL, so the combination cannot arise here.
	dsn += sep + "_defensive=1"
	sep = "&"
	for _, p := range pragmas {
		dsn += sep + "_pragma=" + url.QueryEscape(p)
		sep = "&"
	}

	// dbPath comes from the server configuration and its query string reaches
	// the driver, which runs a `_pragma` value as SQL text: anything after a
	// `;` would run too. Strict pragmas reject such a value before any DSN
	// parameter is applied (#386, SEC-PERSIST-001). The switch is process-wide
	// by design, not a DSN parameter, since the DSN is what it guards.
	sqlite.StrictPragmas(true)

	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}

	// SQLite ":memory:" creates a per-connection database; restrict the
	// connection pool to a single connection so migrations and subsequent
	// queries hit the same store.
	if dbPath == ":memory:" {
		db.SetMaxOpenConns(1)
	} else {
		// Bound the pool for file-backed databases so a burst of concurrent
		// requests cannot spawn unbounded connections/goroutines contending on
		// SQLite locks (#185).
		db.SetMaxOpenConns(25)
		db.SetMaxIdleConns(5)
		db.SetConnMaxLifetime(5 * time.Minute)
	}

	// Ping forces at least one connection open so a DSN-pragma failure
	// (e.g. an unknown pragma name) surfaces here at construction time
	// rather than on the first real query.
	if err := db.PingContext(context.Background()); err != nil {
		if closeErr := db.Close(); closeErr != nil {
			slog.Error("close db after ping failure", "error", closeErr)
		}
		return nil, fmt.Errorf("ping database: %w", err)
	}

	store := &SQLiteStore{db: db}
	for _, option := range options {
		option(store)
	}
	return store, nil
}

func (s *SQLiteStore) credentialDigest(purpose credentialhash.Purpose, raw string) (string, error) {
	if s.hasher == nil {
		return "", ErrCredentialHasherUnavailable
	}
	digest, err := s.hasher.Digest(purpose, []byte(raw))
	if err != nil {
		return "", fmt.Errorf("credential digest: %w: %w", ErrCredentialHasherUnavailable, err)
	}
	return digest, nil
}

// sqlConn is the subset of database/sql operations the migration loader
// needs, satisfied by both *sql.DB and *sql.Conn. Migrate pins a single
// *sql.Conn so the whole run shares one connection.
type sqlConn interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// Migrate applies all pending migrations. Each migration file is executed
// at most once per database — its name is recorded in `schema_migrations`
// once applied. This fixes two latent issues:
//
//   - Destructive recreate-style migrations (e.g. 004_blocklist_fk, which
//     rebuilds `blocklist` via blocklist_new + RENAME) used to run on every
//     start, silently dropping columns that later migrations had added.
//   - Multi-statement migration files used to be Exec'd as one string;
//     `modernc.org/sqlite` stops processing the remainder of the blob on
//     the first error (e.g. a duplicate-column ALTER), so the trailing
//     statements were skipped. We now split each file by top-level `;`
//     boundaries and Exec one statement at a time.
//
// See https://github.com/forgekeep/nebula-mesh/issues/37.
//
// The entire run is pinned to a single pooled connection. PRAGMA
// foreign_keys is connection-scoped, and migration 014 turns it OFF, drops
// and recreates tables, then turns it back ON across separate statements —
// if those statements were dispatched to different pool connections (every
// connection opens with foreign_keys ON via the DSN), the DROP TABLE would
// run with FK enforcement live and cascade-delete every child row
// (certificates, host_addresses, enrollment_tokens, cert_alerts).
func (s *SQLiteStore) Migrate(ctx context.Context) error {
	migrationFiles := []string{
		"001_initial.up.sql",
		"002_config_version.up.sql",
		"003_audit_log.up.sql",
		"004_blocklist_fk.up.sql",
		"005_operators.up.sql",
		"006_operator_totp.up.sql",
		"007_operator_oidc.up.sql",
		"008_host_advanced.up.sql",
		"009_per_operator_cas.up.sql",
		"010_cert_alerts.up.sql",
		"011_server_settings.up.sql",
		"012_agent_auth.up.sql",
		"013_host_mobile.up.sql",
		"014_multi_address.up.sql",
		"015_ca_predecessor.up.sql",
		"016_enrollment_token_hash.up.sql",
		"017_pop_nonces.up.sql",
		"018_host_address_network_uniqueness.up.sql",
		"019_session_token_hash.up.sql",
		"020_operator_totp_timestep.up.sql",
		"021_webhook_subscriptions.up.sql",
		"022_operator_lockout.up.sql",
		"023_mesh_import.up.sql",
		"024_mesh_import_challenge_limits.up.sql",
		"025_oidc_unique.up.sql",
		"026_redeliver_wdf_config.up.sql",
		"027_keyed_credential_cutover.up.sql",
		"028_host_unsafe_networks.up.sql",
		"029_encrypt_operator_totp.up.sql",
		"030_host_nebula_runtime.up.sql",
		"031_host_nebula_restart_pending.up.sql",
		"033_oidc_login_states.up.sql",
		"034_operator_second_factor_attempts.up.sql",
		"035_restrict_legacy_private_webhooks.up.sql",
		"036_redeliver_rotation_config.up.sql",
		"037_automatic_rekey.up.sql",
		"038_redeliver_relay_config.up.sql",
	}

	conn, err := s.db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("pin migration connection: %w", err)
	}
	defer func() {
		// If a migration failed between PRAGMA foreign_keys = OFF and the
		// matching ON, this connection must not rejoin the pool with FK
		// enforcement disabled. Use a fresh context, not the caller's: a
		// canceled ctx (the very thing that aborted the migration mid-way)
		// would otherwise make ExecContext refuse to run, leaving the
		// connection to return to the pool with FK off. Best-effort: a
		// failed restore is logged and the connection closed regardless
		// (sql.Conn.Close returns it to the pool; the raw connection itself
		// is not torn down, so the pragma reset matters).
		restoreCtx := context.WithoutCancel(ctx)
		if _, err := conn.ExecContext(restoreCtx, `PRAGMA foreign_keys = ON`); err != nil {
			slog.Error("restore foreign_keys on migration connection", "error", err)
		}
		if err := conn.Close(); err != nil {
			slog.Error("close migration connection", "error", err)
		}
	}()

	// Tracking table. Created once; idempotent on subsequent starts.
	if _, err := conn.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		name        TEXT PRIMARY KEY,
		applied_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`); err != nil {
		return fmt.Errorf("create schema_migrations: %w", err)
	}

	for _, f := range migrationFiles {
		applied, err := migrationApplied(ctx, conn, f)
		if err != nil {
			return fmt.Errorf("check migration %s: %w", f, err)
		}
		if applied {
			continue
		}
		if f == "026_redeliver_wdf_config.up.sql" || f == "036_redeliver_rotation_config.up.sql" || f == "038_redeliver_relay_config.up.sql" {
			if err := applyConfigRedeliveryMigration(ctx, conn, f); err != nil {
				return err
			}
			continue
		}
		if f == "027_keyed_credential_cutover.up.sql" {
			if err := applyMigration027(ctx, s, conn, f); err != nil {
				return err
			}
			continue
		}
		if f == "029_encrypt_operator_totp.up.sql" {
			if err := applyMigration029(ctx, s, conn, f); err != nil {
				return err
			}
			continue
		}
		// Migration 018 enforces UNIQUE(network_id, address). Before applying it,
		// resolve the data conditions that would otherwise make it fail with a raw
		// SQLite error: a cross-host duplicate (a security defect with no safe
		// automatic winner) fails loud with an actionable message and no schema
		// change, while orphan and same-host-duplicate rows are repaired
		// automatically (and logged). See checkOverlayIPConflicts.
		if f == "018_host_address_network_uniqueness.up.sql" {
			if err := checkOverlayIPConflicts(ctx, conn); err != nil {
				return err
			}
		}
		sqlBytes, err := migrations.FS.ReadFile(f)
		if err != nil {
			return fmt.Errorf("read migration %s: %w", f, err)
		}
		for _, stmt := range splitSQLStatements(string(sqlBytes)) {
			if _, err := conn.ExecContext(ctx, stmt); err != nil {
				if isDuplicateColumnErr(err) {
					// Tolerated for backward compatibility with DBs that
					// partially applied a buggy earlier version of this
					// migration loader.
					continue
				}
				return fmt.Errorf("apply migration %s stmt %q: %w", f, firstLine(stmt), err)
			}
		}
		if _, err := conn.ExecContext(ctx, `INSERT OR REPLACE INTO schema_migrations(name) VALUES (?)`, f); err != nil {
			return fmt.Errorf("record migration %s: %w", f, err)
		}
	}

	// A restored or reopened database must fail at startup if its TOTP secrets
	// cannot be authenticated under the configured master key.
	if err := s.validateTOTPSecrets(ctx, conn); err != nil {
		return fmt.Errorf("validate operator TOTP secrets: %w", err)
	}

	// Repair path for databases that applied the broken pre-#37 loader:
	// `blocklist` may be missing the `ca_id` column even though every
	// migration is now flagged as applied. Re-run the affected ALTER
	// outside the normal migration flow so existing installs heal on the
	// next start.
	if err := repairBlocklistCAID(ctx, conn); err != nil {
		return fmt.Errorf("repair blocklist ca_id: %w", err)
	}
	applied, err := migrationApplied(ctx, conn, hostCertificateRevocationMigration)
	if err != nil {
		return fmt.Errorf("check host certificate revocation migration: %w", err)
	}
	if !applied {
		return s.applyHostCertificateRevocationMigration(ctx, conn)
	}
	return nil
}

// applyConfigRedeliveryMigration records the migration and bumps config versions under one
// SQLite write transaction. Migrate may be called by more than one process
// during an upgrade; the initial marker check in Migrate is therefore not
// enough to make this data migration exactly-once.
func applyConfigRedeliveryMigration(ctx context.Context, conn *sql.Conn, migration string) (err error) {
	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return fmt.Errorf("begin migration %s transaction: %w", migration, err)
	}
	defer func() {
		if err == nil {
			return
		}
		if _, rollbackErr := conn.ExecContext(context.WithoutCancel(ctx), `ROLLBACK`); rollbackErr != nil {
			slog.Error("rollback migration transaction", "migration", migration, "error", rollbackErr)
		}
	}()

	applied, err := migrationApplied(ctx, conn, migration)
	if err != nil {
		return fmt.Errorf("check migration %s in transaction: %w", migration, err)
	}
	if !applied {
		sqlBytes, err := migrations.FS.ReadFile(migration)
		if err != nil {
			return fmt.Errorf("read migration %s: %w", migration, err)
		}
		for _, stmt := range splitSQLStatements(string(sqlBytes)) {
			if _, err := conn.ExecContext(ctx, stmt); err != nil {
				return fmt.Errorf("apply migration %s stmt %q: %w", migration, firstLine(stmt), err)
			}
		}
		if _, err := conn.ExecContext(ctx, `INSERT INTO schema_migrations(name) VALUES (?)`, migration); err != nil {
			return fmt.Errorf("record migration %s: %w", migration, err)
		}
	}
	if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
		return fmt.Errorf("commit migration %s transaction: %w", migration, err)
	}
	return nil
}

// applyMigration027 performs the irreversible credential cutover in one write
// transaction. A collecting mesh import must be completed or canceled before
// upgrade because its plaintext bootstrap token is unavailable for re-keying.
func applyMigration027(ctx context.Context, store *SQLiteStore, conn *sql.Conn, migration string) (err error) {
	applied, err := migrationApplied(ctx, conn, migration)
	if err != nil {
		return fmt.Errorf("check migration %s before guard: %w", migration, err)
	}
	if applied {
		return nil
	}

	var caCount int
	if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM cas`).Scan(&caCount); err != nil {
		return fmt.Errorf("count CAs before %s: %w", migration, err)
	}
	if caCount != 0 {
		if store.credentialCutoverGuard == nil {
			return ErrCredentialCutoverGuardMissing
		}
		if err := store.credentialCutoverGuard(ctx, store); err != nil {
			return fmt.Errorf("validate master key before %s: %w", migration, err)
		}
	}

	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return fmt.Errorf("begin migration %s transaction: %w", migration, err)
	}
	defer func() {
		if err == nil {
			return
		}
		if _, rollbackErr := conn.ExecContext(context.WithoutCancel(ctx), `ROLLBACK`); rollbackErr != nil {
			slog.Error("rollback migration transaction", "migration", migration, "error", rollbackErr)
		}
	}()

	applied, err = migrationApplied(ctx, conn, migration)
	if err != nil {
		return fmt.Errorf("check migration %s in transaction: %w", migration, err)
	}
	if applied {
		if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
			return fmt.Errorf("commit migration %s transaction: %w", migration, err)
		}
		return nil
	}

	var collecting int
	if err := conn.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM mesh_imports WHERE status = 'collecting'`).Scan(&collecting); err != nil {
		return fmt.Errorf("check collecting mesh imports before %s: %w", migration, err)
	}
	if collecting != 0 {
		return fmt.Errorf("%w: %d import(s) must be finalized or canceled before upgrade",
			ErrCredentialCutoverBlocked, collecting)
	}

	sqlBytes, err := migrations.FS.ReadFile(migration)
	if err != nil {
		return fmt.Errorf("read migration %s: %w", migration, err)
	}
	for _, stmt := range splitSQLStatements(string(sqlBytes)) {
		if _, err := conn.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("apply migration %s stmt %q: %w", migration, firstLine(stmt), err)
		}
	}
	for _, stmt := range credentialVerifierTriggers {
		if _, err := conn.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("install migration %s credential trigger: %w", migration, err)
		}
	}
	if _, err := conn.ExecContext(ctx,
		`INSERT INTO schema_migrations(name) VALUES (?)`, migration); err != nil {
		return fmt.Errorf("record migration %s: %w", migration, err)
	}
	if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
		return fmt.Errorf("commit migration %s transaction: %w", migration, err)
	}
	return nil
}

var credentialVerifierTriggers = []string{
	credentialVerifierTrigger("operator_sessions", "token_hash", ""),
	credentialVerifierTrigger("operator_recovery_codes", "code_hash", ""),
	credentialVerifierTrigger("enrollment_tokens", "token_hash", ""),
	credentialVerifierTrigger("operator_api_keys", "key_hash",
		` OR (NEW.revoked_at IS NOT NULL AND NEW.key_hash = 'cutover-v1:api-key:' || NEW.id)`),
	credentialVerifierTrigger("mesh_imports", "token_hash",
		` OR (NEW.status IN ('finalized', 'canceled') AND NEW.token_hash = 'cutover-v1:mesh-import:' || NEW.id)`),
}

func credentialVerifierTrigger(table, column, exception string) string {
	valid := fmt.Sprintf(`(
		length(NEW.%[1]s) = 79
		AND substr(NEW.%[1]s, 1, 15) = 'hmac-sha256-v1:'
		AND substr(NEW.%[1]s, 16) NOT GLOB '*[^0-9a-f]*'
	)`, column)
	return fmt.Sprintf(`
		CREATE TRIGGER credential_hmac_%[1]s_insert
		BEFORE INSERT ON %[1]s
		WHEN NOT (%[3]s%[4]s)
		BEGIN
			SELECT RAISE(ABORT, 'SEC-CREDENTIAL-001: non-canonical credential verifier');
		END;
		CREATE TRIGGER credential_hmac_%[1]s_update
		BEFORE UPDATE ON %[1]s
		WHEN NOT (%[3]s%[4]s)
		BEGIN
			SELECT RAISE(ABORT, 'SEC-CREDENTIAL-001: non-canonical credential verifier');
		END;`, table, column, valid, exception)
}

func migrationApplied(ctx context.Context, db sqlConn, name string) (bool, error) {
	var got string
	row := db.QueryRowContext(ctx, `SELECT name FROM schema_migrations WHERE name = ?`, name)
	if err := row.Scan(&got); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, err
	}
	return got == name, nil
}

// repairBlocklistCAID heals databases that ran the buggy multi-statement
// migration loader before issue #37 was fixed. If `blocklist.ca_id` is
// absent, add it (together with its index) so multi-CA logic works.
func repairBlocklistCAID(ctx context.Context, db sqlConn) error {
	row := db.QueryRowContext(ctx, `SELECT COUNT(1) FROM pragma_table_info('blocklist') WHERE name = 'ca_id'`)
	var n int
	if err := row.Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	if _, err := db.ExecContext(ctx, `ALTER TABLE blocklist ADD COLUMN ca_id TEXT NOT NULL DEFAULT ''`); err != nil {
		if !isDuplicateColumnErr(err) {
			return err
		}
	}
	if _, err := db.ExecContext(ctx, `CREATE INDEX IF NOT EXISTS idx_blocklist_ca ON blocklist(ca_id)`); err != nil {
		return err
	}
	// Backfill ca_id for legacy rows whose owning host still exists, so the
	// per-CA poll scope (#203) covers entries written before ca_id was set.
	// Orphan rows (host already deleted, host_id NULL) stay '' and are treated
	// as a broadcast fail-safe by GetBlocklistForCA.
	if _, err := db.ExecContext(ctx,
		`UPDATE blocklist
		    SET ca_id = COALESCE((SELECT h.ca_id FROM hosts h WHERE h.id = blocklist.host_id), '')
		  WHERE ca_id = '' AND host_id IS NOT NULL`); err != nil {
		return err
	}
	return nil
}

// maxConflictsListed caps how many cross-host conflict groups (and hosts per
// group) the fail-loud message enumerates, and how many auto-repaired rows the
// cleanup logs sample, so a pathological database can't produce a multi-megabyte
// startup error or log line.
const maxConflictsListed = 20

// overlayConflict is one (network, address) claimed by two or more distinct
// hosts — a security defect with no safe automatic winner.
type overlayConflict struct {
	network, address string
	hosts            []string // "name (id)", distinct, first-seen order
}

// checkOverlayIPConflicts runs before migration 018 applies its
// UNIQUE(network_id, address) index over host_addresses. 018 has two reachable
// failure modes on a valid schema: the backfill UPDATE hits a NOT NULL violation
// on an orphan host_addresses row (whose host no longer exists), and CREATE
// UNIQUE INDEX fails on a duplicate (network_id, address). The duplicate case
// splits in two:
//
//   - Cross-host (two or more distinct hosts share one overlay IP): a security
//     defect — a CA has issued certificates that let one host receive another's
//     traffic. There is no data-derivable answer to which host should keep the
//     address, so this fails loud with an actionable message and the database is
//     left untouched for an operator to resolve.
//   - Same-host (one host bound to the same address at two positions) and orphan
//     rows: redundant/dangling data with no policy decision and no certificate
//     implication, so they are repaired automatically (and logged) rather than
//     blocking startup.
//
// It runs before 018 adds network_id, so the cross-host query derives the
// network by joining host_addresses to hosts. Returns a fail-loud error only for
// the cross-host case; returns nil (after any auto-repair) otherwise.
func checkOverlayIPConflicts(ctx context.Context, db sqlConn) error {
	conflicts, err := crossHostOverlayConflicts(ctx, db)
	if err != nil {
		return err
	}
	if len(conflicts) > 0 {
		// Irreducible: bail to the operator without mutating anything, so the
		// "no schema changes were made" guarantee holds and any orphan/same-host
		// rows are left for the post-resolution restart to repair.
		return errors.New(formatCrossHostConflicts(conflicts))
	}
	// No cross-host conflict remains, so the rest is safe to repair in place.
	if err := cleanOrphanHostAddresses(ctx, db); err != nil {
		return err
	}
	return cleanSameHostAddressDuplicates(ctx, db)
}

// crossHostOverlayConflicts returns every host_addresses row whose
// (network_id, address) group is claimed by two or more distinct hosts, grouped
// by (network, address) with distinct hosts listed in scan order.
func crossHostOverlayConflicts(ctx context.Context, db sqlConn) ([]overlayConflict, error) {
	rows, err := db.QueryContext(ctx, `
		SELECT h.network_id, ha.address, h.id, h.name
		FROM host_addresses ha
		JOIN hosts h ON h.id = ha.host_id
		WHERE (
			SELECT COUNT(DISTINCT h2.id)
			FROM host_addresses ha2
			JOIN hosts h2 ON h2.id = ha2.host_id
			WHERE h2.network_id = h.network_id AND ha2.address = ha.address
		) >= 2
		ORDER BY h.network_id, ha.address, h.id`)
	if err != nil {
		return nil, fmt.Errorf("check cross-host overlay-ip conflicts: %w", err)
	}
	defer func() {
		if cerr := rows.Close(); cerr != nil {
			slog.Error("close cross-host overlay-ip rows", "error", cerr)
		}
	}()

	var order []string
	groups := map[string]*overlayConflict{}
	seenHost := map[string]bool{} // key = network\x00address\x00hostID
	for rows.Next() {
		var network, address, hostID, hostName string
		if err := rows.Scan(&network, &address, &hostID, &hostName); err != nil {
			return nil, fmt.Errorf("scan cross-host overlay-ip conflict: %w", err)
		}
		key := network + "\x00" + address
		g := groups[key]
		if g == nil {
			g = &overlayConflict{network: network, address: address}
			groups[key] = g
			order = append(order, key)
		}
		hk := key + "\x00" + hostID
		if !seenHost[hk] {
			seenHost[hk] = true
			g.hosts = append(g.hosts, fmt.Sprintf("%s (%s)", hostName, hostID))
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate cross-host overlay-ip conflicts: %w", err)
	}

	out := make([]overlayConflict, 0, len(order))
	for _, key := range order {
		out = append(out, *groups[key])
	}
	return out, nil
}

// formatCrossHostConflicts builds the operator-facing fail-loud message. The
// cert-revocation guidance is deliberately precise: removing a host_addresses
// row (or reassigning the address) does NOT revoke the displaced host's
// certificate — only deleting the host through the management API/UI blocklists
// it (DeleteHostAndBlockCert). And because the server is down during this
// failure, that path is unavailable until the duplicate is cleared and the
// server boots, hence the two-phase wording.
func formatCrossHostConflicts(conflicts []overlayConflict) string {
	var b strings.Builder
	fmt.Fprintf(&b, "migration 018 (network-scoped overlay-IP uniqueness) cannot be applied: "+
		"%d overlay IP(s) are each claimed by more than one host. The server will not start "+
		"until these are resolved:\n", len(conflicts))
	for i, c := range conflicts {
		if i >= maxConflictsListed {
			fmt.Fprintf(&b, "  … and %d more\n", len(conflicts)-maxConflictsListed)
			break
		}
		fmt.Fprintf(&b, "  network %s — IP %s — hosts: %s\n", c.network, c.address, joinCapped(c.hosts))
	}
	b.WriteString("\nTwo hosts sharing one overlay IP is a security defect: a CA has issued " +
		"certificates that let one host receive the other's traffic, and there is no safe " +
		"automatic choice of which host keeps the address.\n\n" +
		"Resolve: remove one host's binding to the conflicting address from host_addresses so the " +
		"migration can apply and the server can start. Removing the row does NOT revoke the " +
		"displaced host's certificate — it stays valid until revoked. Once the server is running, " +
		"delete the displaced host through the management interface (which blocklists its " +
		"certificate). Resolving this before upgrading, while the server is still running, avoids " +
		"the startup failure entirely. No schema changes were made.")
	return b.String()
}

// cleanOrphanHostAddresses deletes host_addresses rows whose host_id no longer
// matches any hosts row. These are dangling bindings (only reachable with
// foreign keys disabled — e.g. a restored or hand-edited database); 018's
// backfill UPDATE would otherwise fail on them. Logged when any are removed.
func cleanOrphanHostAddresses(ctx context.Context, db sqlConn) error {
	sample, err := sampleHostAddresses(ctx, db, `
		SELECT host_id, address FROM host_addresses
		WHERE NOT EXISTS (SELECT 1 FROM hosts h WHERE h.id = host_addresses.host_id)
		ORDER BY host_id, address LIMIT ?`)
	if err != nil {
		return err
	}
	res, err := db.ExecContext(ctx, `
		DELETE FROM host_addresses
		WHERE NOT EXISTS (SELECT 1 FROM hosts h WHERE h.id = host_addresses.host_id)`)
	if err != nil {
		return fmt.Errorf("remove orphan host_addresses: %w", err)
	}
	if n, _ := res.RowsAffected(); n > 0 {
		slog.Warn("migration 018: removed orphaned host_addresses rows (referenced host no longer exists)",
			"count", n, "sample", sample)
	}
	return nil
}

// cleanSameHostAddressDuplicates collapses rows where one host holds the same
// address at more than one position, keeping the lowest-rowid row. This is a
// redundant binding for a single host — same certificate, no winner to choose —
// so it is safe to repair automatically. Logged when any are removed.
func cleanSameHostAddressDuplicates(ctx context.Context, db sqlConn) error {
	sample, err := sampleHostAddresses(ctx, db, `
		SELECT host_id, address FROM host_addresses ha
		WHERE EXISTS (
			SELECT 1 FROM host_addresses ha2
			WHERE ha2.host_id = ha.host_id AND ha2.address = ha.address
			  AND ha2.rowid < ha.rowid)
		ORDER BY host_id, address LIMIT ?`)
	if err != nil {
		return err
	}
	res, err := db.ExecContext(ctx, `
		DELETE FROM host_addresses
		WHERE rowid IN (
			SELECT ha.rowid FROM host_addresses ha
			WHERE EXISTS (
				SELECT 1 FROM host_addresses ha2
				WHERE ha2.host_id = ha.host_id AND ha2.address = ha.address
				  AND ha2.rowid < ha.rowid))`)
	if err != nil {
		return fmt.Errorf("collapse same-host duplicate host_addresses: %w", err)
	}
	if n, _ := res.RowsAffected(); n > 0 {
		slog.Warn("migration 018: collapsed duplicate same-host overlay-IP bindings",
			"count", n, "sample", sample)
	}
	return nil
}

// sampleHostAddresses runs query — a complete, in-package literal that selects
// host_id, address and ends with LIMIT ? — and returns up to maxConflictsListed
// "host_id=…/address=…" labels for log context before a cleanup DELETE.
func sampleHostAddresses(ctx context.Context, db sqlConn, query string) ([]string, error) {
	rows, err := db.QueryContext(ctx, query, maxConflictsListed)
	if err != nil {
		return nil, fmt.Errorf("sample host_addresses: %w", err)
	}
	defer func() {
		if cerr := rows.Close(); cerr != nil {
			slog.Error("close host_addresses sample rows", "error", cerr)
		}
	}()
	var out []string
	for rows.Next() {
		var hostID, address string
		if err := rows.Scan(&hostID, &address); err != nil {
			return nil, fmt.Errorf("scan host_addresses sample: %w", err)
		}
		out = append(out, fmt.Sprintf("host_id=%s/address=%s", hostID, address))
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate host_addresses sample: %w", err)
	}
	return out, nil
}

// joinCapped joins host labels with ", ", truncating to maxConflictsListed with
// an "… and N more" suffix so a single IP claimed by many hosts can't bloat the
// message.
func joinCapped(hosts []string) string {
	if len(hosts) <= maxConflictsListed {
		return strings.Join(hosts, ", ")
	}
	return strings.Join(hosts[:maxConflictsListed], ", ") +
		fmt.Sprintf(", … and %d more", len(hosts)-maxConflictsListed)
}

// splitSQLStatements splits a SQL script on top-level `;` boundaries. It
// understands single- and double-quoted strings and `--` line comments,
// which is enough for the migration files we ship (no nested BEGIN/END or
// string-quoted semicolons elsewhere). Empty trailing statements are
// dropped.
func splitSQLStatements(src string) []string {
	var (
		out      []string
		current  []byte
		inSingle bool
		inDouble bool
		inLine   bool
		paren    int
	)
	for i := 0; i < len(src); i++ {
		c := src[i]
		if inLine {
			current = append(current, c)
			if c == '\n' {
				inLine = false
			}
			continue
		}
		switch {
		case !inSingle && !inDouble && c == '-' && i+1 < len(src) && src[i+1] == '-':
			inLine = true
			current = append(current, c)
		case !inDouble && c == '\'':
			inSingle = !inSingle
			current = append(current, c)
		case !inSingle && c == '"':
			inDouble = !inDouble
			current = append(current, c)
		case !inSingle && !inDouble && c == '(':
			paren++
			current = append(current, c)
		case !inSingle && !inDouble && c == ')':
			if paren > 0 {
				paren--
			}
			current = append(current, c)
		case !inSingle && !inDouble && paren == 0 && c == ';':
			stmt := strings.TrimSpace(string(current))
			if stmt != "" {
				out = append(out, stmt)
			}
			current = current[:0]
		default:
			current = append(current, c)
		}
	}
	if tail := strings.TrimSpace(string(current)); tail != "" {
		out = append(out, tail)
	}
	return out
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

func isDuplicateColumnErr(err error) bool {
	return err != nil && strings.Contains(err.Error(), "duplicate column name")
}

// DB returns the underlying *sql.DB for advanced usage.
func (s *SQLiteStore) DB() *sql.DB {
	return s.db
}

// Close closes the database.
func (s *SQLiteStore) Close() error {
	return s.db.Close()
}

// Ping verifies the database connection is alive.
func (s *SQLiteStore) Ping(ctx context.Context) error {
	return s.db.PingContext(ctx)
}

// --- Networks ---

// setNetworkCIDRs replaces all CIDRs for a network in a transaction.
// Deletes existing rows and inserts new ones with position-based ordering.
func (s *SQLiteStore) setNetworkCIDRs(ctx context.Context, tx *sql.Tx, networkID string, cidrs []string) error {
	if _, err := tx.ExecContext(ctx, "DELETE FROM network_cidrs WHERE network_id = ?", networkID); err != nil {
		return fmt.Errorf("delete network cidrs: %w", err)
	}

	for position, cidr := range cidrs {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO network_cidrs (network_id, position, cidr) VALUES (?, ?, ?)`,
			networkID, position, cidr,
		); err != nil {
			return fmt.Errorf("insert network cidr at position %d: %w", position, err)
		}
	}
	return nil
}

// loadNetworkCIDRs retrieves all CIDRs for a network in order.
func (s *SQLiteStore) loadNetworkCIDRs(ctx context.Context, networkID string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT cidr FROM network_cidrs WHERE network_id = ? ORDER BY position`,
		networkID,
	)
	if err != nil {
		return nil, fmt.Errorf("query network cidrs: %w", err)
	}
	defer func() {
		if err := rows.Close(); err != nil {
			slog.Error("close rows", "error", err)
		}
	}()

	var cidrs []string
	for rows.Next() {
		var cidr string
		if err := rows.Scan(&cidr); err != nil {
			return nil, fmt.Errorf("scan cidr: %w", err)
		}
		cidrs = append(cidrs, cidr)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate cidrs: %w", err)
	}

	// Return empty slice instead of nil for consistency
	if cidrs == nil {
		cidrs = make([]string, 0)
	}
	return cidrs, nil
}

func (s *SQLiteStore) CreateNetwork(ctx context.Context, n *models.Network) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	defer func() {
		if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
			slog.Error("rollback", "error", err)
		}
	}()

	result, err := tx.ExecContext(ctx,
		`INSERT INTO networks (id, name, created_at, ca_id)
		 SELECT ?, ?, ?, ?
		 WHERE NOT EXISTS (
			SELECT 1 FROM mesh_imports WHERE ca_id = ? AND status = ?
		 )`,
		n.ID, n.Name, n.CreatedAt, n.CAID, n.CAID, models.MeshImportStatusCollecting,
	)
	if err != nil {
		return fmt.Errorf("insert network: %w", err)
	}
	if rows, err := result.RowsAffected(); err != nil {
		return fmt.Errorf("insert network rows: %w", err)
	} else if rows == 0 {
		return ErrMeshImportInProgress
	}

	if err := s.setNetworkCIDRs(ctx, tx, n.ID, n.CIDRs); err != nil {
		return err
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit tx: %w", err)
	}
	return nil
}

func (s *SQLiteStore) UpdateNetwork(ctx context.Context, n *models.Network) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	defer func() {
		if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
			slog.Error("rollback", "error", err)
		}
	}()

	result, err := tx.ExecContext(ctx,
		`UPDATE networks SET name = ?, ca_id = ?
		 WHERE id = ? AND NOT EXISTS (
			SELECT 1 FROM mesh_imports
			WHERE status = ? AND (network_id = ? OR ca_id = ?)
		 )`,
		n.Name, n.CAID, n.ID, models.MeshImportStatusCollecting, n.ID, n.CAID,
	)
	if err != nil {
		return fmt.Errorf("update network: %w", err)
	}

	rows, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("rows affected: %w", err)
	}
	if rows == 0 {
		return meshImportNetworkOrCAUpdateError(ctx, tx, n.ID, n.CAID)
	}

	if err := s.setNetworkCIDRs(ctx, tx, n.ID, n.CIDRs); err != nil {
		return err
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit tx: %w", err)
	}
	return nil
}

func (s *SQLiteStore) GetNetwork(ctx context.Context, id string) (*models.Network, error) {
	n := &models.Network{}
	err := s.db.QueryRowContext(ctx,
		`SELECT id, name, created_at, ca_id FROM networks WHERE id = ?`, id,
	).Scan(&n.ID, &n.Name, &n.CreatedAt, &n.CAID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get network: %w", err)
	}

	cidrs, err := s.loadNetworkCIDRs(ctx, n.ID)
	if err != nil {
		return nil, err
	}
	n.CIDRs = cidrs

	return n, nil
}

func (s *SQLiteStore) ListNetworks(ctx context.Context) ([]*models.Network, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, name, created_at, ca_id FROM networks ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("list networks: %w", err)
	}

	// Scan all networks first before querying for CIDRs.
	// This avoids nested queries on SQLite which can cause deadlocks.
	// `rows` is closed explicitly (not via defer) so loadNetworkCIDRs below
	// can run on the same connection.
	result := make([]*models.Network, 0)
	for rows.Next() {
		n := &models.Network{}
		if err := rows.Scan(&n.ID, &n.Name, &n.CreatedAt, &n.CAID); err != nil {
			_ = rows.Close() //nolint:sqlclosecheck // see comment above
			return nil, fmt.Errorf("scan network: %w", err)
		}
		result = append(result, n)
	}
	_ = rows.Close() //nolint:sqlclosecheck // see comment above

	if err := rows.Err(); err != nil {
		return nil, err
	}

	// Load CIDRs for each network after closing the rows.
	for _, n := range result {
		cidrs, err := s.loadNetworkCIDRs(ctx, n.ID)
		if err != nil {
			return nil, err
		}
		n.CIDRs = cidrs
	}

	return result, nil
}

// --- Hosts ---

// setHostAddresses replaces a host's overlay addresses. Each row carries the
// host's network_id so the UNIQUE(network_id, address) index (migration 018)
// enforces that an overlay IP belongs to at most one host per network. The
// ON CONFLICT(network_id, address) DO NOTHING clause turns a cross-host
// collision into a RowsAffected==0 signal (mapped to ErrIPTaken) instead of a
// raw constraint error, while any *other* violation (PRIMARY KEY, NOT NULL)
// still surfaces normally rather than being silently swallowed. This is the
// authoritative guard against the create/update TOCTOU; validateHostIPs in the
// API layer is a friendly fast-path that returns a 400 naming the conflicting
// host before the write is attempted.
func (s *SQLiteStore) setHostAddresses(ctx context.Context, tx *sql.Tx, hostID, networkID string, addrs []string) error {
	if _, err := tx.ExecContext(ctx, "DELETE FROM host_addresses WHERE host_id = ?", hostID); err != nil {
		return fmt.Errorf("delete host addresses: %w", err)
	}

	for position, addr := range addrs {
		res, err := tx.ExecContext(ctx,
			`INSERT INTO host_addresses (host_id, position, address, network_id)
			 VALUES (?, ?, ?, ?)
			 ON CONFLICT(network_id, address) DO NOTHING`,
			hostID, position, addr, networkID,
		)
		if err != nil {
			return fmt.Errorf("insert host address at position %d: %w", position, err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return fmt.Errorf("host address rows affected at position %d: %w", position, err)
		}
		if n == 0 {
			return fmt.Errorf("nebula_ip %s: %w", addr, ErrIPTaken)
		}
	}
	return nil
}

type hostAddressQuerier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// queryHostAddresses retrieves all addresses for a host in order from either a
// database handle or an existing transaction.
func queryHostAddresses(ctx context.Context, querier hostAddressQuerier, hostID string) ([]string, error) {
	rows, err := querier.QueryContext(ctx,
		`SELECT address FROM host_addresses WHERE host_id = ? ORDER BY position`,
		hostID,
	)
	if err != nil {
		return nil, fmt.Errorf("query host addresses: %w", err)
	}
	defer func() {
		if err := rows.Close(); err != nil {
			slog.Error("close rows", "error", err)
		}
	}()

	var addrs []string
	for rows.Next() {
		var addr string
		if err := rows.Scan(&addr); err != nil {
			return nil, fmt.Errorf("scan address: %w", err)
		}
		addrs = append(addrs, addr)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate addresses: %w", err)
	}

	// Return empty slice instead of nil for consistency
	if addrs == nil {
		addrs = make([]string, 0)
	}
	return addrs, nil
}

// loadHostAddresses retrieves all addresses for a host in order.
func (s *SQLiteStore) loadHostAddresses(ctx context.Context, hostID string) ([]string, error) {
	return queryHostAddresses(ctx, s.db, hostID)
}

func (s *SQLiteStore) CreateHost(ctx context.Context, h *models.Host) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	defer func() {
		if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
			slog.Error("rollback", "error", err)
		}
	}()

	groupsJSON, err := json.Marshal(h.Groups)
	if err != nil {
		return fmt.Errorf("marshal groups: %w", err)
	}
	advancedJSON, err := marshalAdvanced(h.Advanced)
	if err != nil {
		return err
	}
	unsafeNetworksJSON := marshalUnsafeNetworks(h.UnsafeNetworks)

	result, err := tx.ExecContext(ctx,
		`INSERT INTO hosts (id, network_id, name, groups_json, role, is_lighthouse, is_relay, public_ip, listen_port, status, created_at, updated_at, advanced_json, ca_id, kind, variant, unsafe_networks_json)
		 SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
		 WHERE NOT EXISTS (
			SELECT 1 FROM mesh_imports WHERE network_id = ? AND status = ?
		 )`,
		h.ID, h.NetworkID, h.Name, string(groupsJSON),
		h.Role, h.IsLighthouse, h.IsRelay, h.PublicIP, h.ListenPort,
		h.Status, h.CreatedAt, h.UpdatedAt, advancedJSON, h.CAID,
		string(h.Kind), string(h.Variant), unsafeNetworksJSON,
		h.NetworkID, models.MeshImportStatusCollecting,
	)
	if err != nil {
		// A unique violation here is almost certainly the name, since
		// UNIQUE(network_id, name) is the table's only unique index today —
		// but confirm it instead of assuming. Were a later migration to add
		// another unique index, guessing would blame the name for an
		// unrelated failure; unconfirmed, the raw error stands and the caller
		// reports a server fault, which is the honest answer. Non-constraint
		// failures stay clear of this path entirely (a full disk raises
		// SQLITE_FULL, not SQLITE_CONSTRAINT_UNIQUE). Overlay-address
		// collisions are separate: setHostAddresses maps those to ErrIPTaken.
		if isSQLiteUniqueViolation(err) {
			if taken, lookupErr := hostNameTaken(ctx, tx, h.NetworkID, h.Name, h.ID); lookupErr == nil && taken {
				return fmt.Errorf("host name %q: %w", h.Name, ErrDuplicateEntry)
			}
		}
		return fmt.Errorf("insert host: %w", err)
	}
	if rows, err := result.RowsAffected(); err != nil {
		return fmt.Errorf("insert host rows: %w", err)
	} else if rows == 0 {
		return ErrMeshImportInProgress
	}

	if err := s.setHostAddresses(ctx, tx, h.ID, h.NetworkID, h.NebulaIPs); err != nil {
		return err
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit tx: %w", err)
	}
	return nil
}

// marshalUnsafeNetworks renders a host's unsafe networks for the
// unsafe_networks_json column. A nil slice stores as "[]" rather than "null"
// so the column's NOT NULL DEFAULT and every written row agree on one
// representation of "advertises nothing". Marshaling a []string cannot fail,
// so callers get a plain string rather than an error they cannot act on.
func marshalUnsafeNetworks(networks []string) string {
	if len(networks) == 0 {
		return "[]"
	}
	b, err := json.Marshal(networks)
	if err != nil {
		// Unreachable: encoding/json has no failure mode for []string.
		return "[]"
	}
	return string(b)
}

func marshalAdvanced(adv *models.HostAdvanced) (string, error) {
	if adv == nil {
		return "", nil
	}
	b, err := json.Marshal(adv)
	if err != nil {
		return "", fmt.Errorf("marshal advanced: %w", err)
	}
	return string(b), nil
}

func (s *SQLiteStore) scanHost(scanner interface {
	Scan(dest ...any) error
}) (*models.Host, error) {
	h := &models.Host{}
	var groupsJSON string
	var advancedJSON string
	var publicIP sql.NullString
	var certFP sql.NullString
	var prevCertFP sql.NullString
	var certExpires sql.NullTime
	var certRotatedAt sql.NullTime
	var lastSeen sql.NullTime
	var signingPub sql.NullString
	var kind string
	var variant string
	var unsafeNetworksJSON string
	var nebulaReportedAt sql.NullTime
	var restartPendingAt sql.NullTime

	err := scanner.Scan(
		&h.ID, &h.NetworkID, &h.Name, &groupsJSON,
		&h.Role, &h.IsLighthouse, &h.IsRelay, &publicIP, &h.ListenPort,
		&h.Status, &certFP, &certExpires, &lastSeen,
		&h.CreatedAt, &h.UpdatedAt, &advancedJSON, &h.CAID,
		&prevCertFP, &certRotatedAt, &h.PendingRekey, &signingPub, &kind, &variant,
		&unsafeNetworksJSON, &h.NebulaVersion, &h.NebulaOS, &nebulaReportedAt, &restartPendingAt,
	)
	if err != nil {
		return nil, err
	}

	if err := json.Unmarshal([]byte(groupsJSON), &h.Groups); err != nil {
		return nil, fmt.Errorf("unmarshal groups: %w", err)
	}
	if err := json.Unmarshal([]byte(unsafeNetworksJSON), &h.UnsafeNetworks); err != nil {
		return nil, fmt.Errorf("unmarshal unsafe networks: %w", err)
	}
	if advancedJSON != "" {
		var adv models.HostAdvanced
		if err := json.Unmarshal([]byte(advancedJSON), &adv); err != nil {
			return nil, fmt.Errorf("unmarshal advanced: %w", err)
		}
		h.Advanced = &adv
	}
	if publicIP.Valid {
		h.PublicIP = publicIP.String
	}
	if certFP.Valid {
		h.CertFingerprint = certFP.String
	}
	if prevCertFP.Valid {
		h.PrevCertFingerprint = prevCertFP.String
	}
	if certExpires.Valid {
		h.CertExpiresAt = &certExpires.Time
	}
	if certRotatedAt.Valid {
		h.CertRotatedAt = &certRotatedAt.Time
	}
	if lastSeen.Valid {
		h.LastSeenAt = &lastSeen.Time
	}
	if nebulaReportedAt.Valid {
		h.NebulaReportedAt = &nebulaReportedAt.Time
	}
	if restartPendingAt.Valid {
		h.NebulaRestartPendingAt = &restartPendingAt.Time
	}
	if signingPub.Valid {
		h.SigningPubPEM = signingPub.String
	}
	h.Kind = models.HostKind(kind)
	h.Variant = models.HostVariant(variant)

	return h, nil
}

const hostColumns = `id, network_id, name, groups_json, role, is_lighthouse, is_relay, public_ip, listen_port, status, cert_fingerprint, cert_expires_at, last_seen_at, created_at, updated_at, advanced_json, ca_id, prev_cert_fingerprint, cert_rotated_at, pending_rekey, signing_pub_pem, kind, variant, unsafe_networks_json, nebula_version, nebula_os, nebula_reported_at, nebula_restart_pending_at`

func (s *SQLiteStore) GetHost(ctx context.Context, id string) (*models.Host, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+hostColumns+` FROM hosts WHERE id = ?`, id)
	h, err := s.scanHost(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get host: %w", err)
	}

	addrs, err := s.loadHostAddresses(ctx, h.ID)
	if err != nil {
		return nil, err
	}
	h.NebulaIPs = addrs

	return h, nil
}

// GetHostByName resolves a host by the name it holds inside a network. The
// UNIQUE(network_id, name) constraint makes the pair a key, so the lookup is
// an index seek and can return at most one row. Transports use it as the
// friendly pre-check before a create or rename, mirroring what
// validateHostIPs does for overlay addresses: report the collision — naming
// the host that already holds it — before attempting the write.
// hostNameTaken reports whether some host *other than* excludeID already
// holds name in the network. It runs on the caller's transaction rather than
// s.db on purpose: an in-memory store caps the pool at a single connection
// (see NewSQLiteStore), so querying s.db while a transaction is open would
// deadlock. Reusing tx after a failed statement is sound — SQLite's default
// ABORT conflict resolution rolls back only the offending statement, leaving
// the transaction usable.
func hostNameTaken(ctx context.Context, tx *sql.Tx, networkID, name, excludeID string) (bool, error) {
	var taken int
	err := tx.QueryRowContext(ctx,
		`SELECT EXISTS(SELECT 1 FROM hosts WHERE network_id = ? AND name = ? AND id <> ?)`,
		networkID, name, excludeID).Scan(&taken)
	if err != nil {
		return false, fmt.Errorf("check host name taken: %w", err)
	}
	return taken == 1, nil
}

func (s *SQLiteStore) GetHostByName(ctx context.Context, networkID, name string) (*models.Host, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT `+hostColumns+` FROM hosts WHERE network_id = ? AND name = ?`,
		networkID, name)
	h, err := s.scanHost(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get host by name: %w", err)
	}

	addrs, err := s.loadHostAddresses(ctx, h.ID)
	if err != nil {
		return nil, err
	}
	h.NebulaIPs = addrs

	return h, nil
}

// GetHostByFingerprint resolves the host by either its current or previous
// cert fingerprint. The previous-fingerprint match window exists so cert
// auto-rotation does not lock the agent out between server-side cert update
// and on-disk cert write (ADR 0004 §7.1 cert rotation overlap).
//
// The returned host's CertFingerprint always reflects the row's current
// value; callers that need to know which fingerprint matched can compare
// against the input.
func (s *SQLiteStore) GetHostByFingerprint(ctx context.Context, fingerprint string) (*models.Host, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT `+hostColumns+` FROM hosts WHERE cert_fingerprint = ? OR prev_cert_fingerprint = ?`,
		fingerprint, fingerprint,
	)
	h, err := s.scanHost(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get host by fingerprint: %w", err)
	}

	addrs, err := s.loadHostAddresses(ctx, h.ID)
	if err != nil {
		return nil, err
	}
	h.NebulaIPs = addrs

	return h, nil
}

func (s *SQLiteStore) ListHosts(ctx context.Context, filter HostFilter) ([]*models.Host, error) {
	query := `SELECT ` + hostColumns + ` FROM hosts WHERE 1=1`
	var args []any

	if filter.NetworkID != "" {
		query += ` AND network_id = ?`
		args = append(args, filter.NetworkID)
	}
	if filter.Status != "" {
		query += ` AND status = ?`
		args = append(args, filter.Status)
	}
	if filter.Group != "" {
		escaped := strings.ReplaceAll(filter.Group, `\`, `\\`)
		escaped = strings.ReplaceAll(escaped, `%`, `\%`)
		escaped = strings.ReplaceAll(escaped, `_`, `\_`)
		query += ` AND groups_json LIKE ? ESCAPE '\'`
		args = append(args, `%"`+escaped+`"%`)
	}
	if len(filter.CAIDs) > 0 {
		// Bind the CA-id set as a single JSON-array parameter and expand it via
		// json_each, so the query string stays constant (no dynamic SQL
		// concatenation) while the ids remain fully parameterized.
		idsJSON, err := json.Marshal(filter.CAIDs)
		if err != nil {
			return nil, fmt.Errorf("marshal ca id filter: %w", err)
		}
		query += ` AND ca_id IN (SELECT value FROM json_each(?))`
		args = append(args, string(idsJSON))
	}
	query += ` ORDER BY name`
	if filter.Limit > 0 {
		query += ` LIMIT ?`
		args = append(args, filter.Limit)
	}

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list hosts: %w", err)
	}

	// Scan all hosts first before querying for addresses.
	// This avoids nested queries on SQLite which can cause deadlocks.
	// `rows` is closed explicitly (not via defer) so loadHostAddresses below
	// can run on the same connection.
	result := make([]*models.Host, 0)
	for rows.Next() {
		h, err := s.scanHost(rows)
		if err != nil {
			_ = rows.Close() //nolint:sqlclosecheck // see comment above
			return nil, fmt.Errorf("scan host: %w", err)
		}
		result = append(result, h)
	}
	_ = rows.Close() //nolint:sqlclosecheck // see comment above

	if err := rows.Err(); err != nil {
		return nil, err
	}

	// Load addresses for each host after closing the rows.
	for _, h := range result {
		addrs, err := s.loadHostAddresses(ctx, h.ID)
		if err != nil {
			return nil, err
		}
		h.NebulaIPs = addrs
	}

	return result, nil
}

// UpdateHost persists all host fields.
// NOTE: mutates h.UpdatedAt to current time.
func (s *SQLiteStore) UpdateHost(ctx context.Context, h *models.Host) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	defer func() {
		if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
			slog.Error("rollback", "error", err)
		}
	}()

	groupsJSON, err := json.Marshal(h.Groups)
	if err != nil {
		return fmt.Errorf("marshal groups: %w", err)
	}

	advancedJSON, err := marshalAdvanced(h.Advanced)
	if err != nil {
		return err
	}
	unsafeNetworksJSON := marshalUnsafeNetworks(h.UnsafeNetworks)
	h.UpdatedAt = time.Now()
	// config_version=0 is part of the same statement (SEC-PERSIST-001): the
	// mutated host state and the re-publish trigger must commit atomically.
	// A separate best-effort reset could fail after commit, leaving an agent
	// serving a stale — possibly more permissive — config forever.
	result, err := tx.ExecContext(ctx,
		`UPDATE hosts SET name=?, groups_json=?, role=?, is_lighthouse=?, is_relay=?,
		 public_ip=?, listen_port=?, status=?, cert_fingerprint=?, cert_expires_at=?,
		 last_seen_at=?, updated_at=?, advanced_json=?, kind=?, variant=?, pending_rekey=?,
		 unsafe_networks_json=?, config_version=0 WHERE id=?`,
		h.Name, string(groupsJSON), h.Role, h.IsLighthouse, h.IsRelay,
		h.PublicIP, h.ListenPort, h.Status, h.CertFingerprint, h.CertExpiresAt,
		h.LastSeenAt, h.UpdatedAt, advancedJSON, string(h.Kind), string(h.Variant), h.PendingRekey,
		unsafeNetworksJSON, h.ID,
	)
	if err != nil {
		// Same reasoning as the insert paths: a rename onto a name another
		// host already holds trips UNIQUE(network_id, name). Excluding this
		// host's own id keeps an edit that leaves the name untouched from
		// looking like a collision with itself.
		if isSQLiteUniqueViolation(err) {
			if taken, lookupErr := hostNameTaken(ctx, tx, h.NetworkID, h.Name, h.ID); lookupErr == nil && taken {
				return fmt.Errorf("host name %q: %w", h.Name, ErrDuplicateEntry)
			}
		}
		return fmt.Errorf("update host: %w", err)
	}

	rows, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("update host rows affected: %w", err)
	}
	if rows == 0 {
		return ErrNotFound
	}

	if err := s.setHostAddresses(ctx, tx, h.ID, h.NetworkID, h.NebulaIPs); err != nil {
		return err
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit tx: %w", err)
	}
	return nil
}

func (s *SQLiteStore) UpdateHostLastSeen(ctx context.Context, id string, t time.Time) error {
	result, err := s.db.ExecContext(ctx,
		`UPDATE hosts SET last_seen_at=?, updated_at=? WHERE id=?`,
		t, time.Now(), id,
	)
	if err != nil {
		return fmt.Errorf("update host last seen: %w", err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("update host last seen rows affected: %w", err)
	}
	if rows == 0 {
		return ErrNotFound
	}
	return nil
}

// ReportHostNebulaRuntime records the Nebula version and OS an agent reported
// and reports whether either changed. A change resets config_version in the
// same transaction (SEC-PERSIST-001), so the next poll renders config for the
// new version; a repeated report only refreshes nebula_reported_at.
func (s *SQLiteStore) ReportHostNebulaRuntime(ctx context.Context, id, version, os string, at time.Time) (bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("begin tx: %w", err)
	}
	defer func() {
		if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
			slog.Error("rollback", "error", err)
		}
	}()

	result, err := tx.ExecContext(ctx,
		`UPDATE hosts SET nebula_version=?, nebula_os=?, config_version=0, updated_at=?
		 WHERE id=? AND (nebula_version<>? OR nebula_os<>?)`,
		version, os, time.Now(), id, version, os,
	)
	if err != nil {
		return false, fmt.Errorf("update host nebula runtime: %w", err)
	}
	changedRows, err := result.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("update host nebula runtime rows affected: %w", err)
	}

	result, err = tx.ExecContext(ctx, `UPDATE hosts SET nebula_reported_at=? WHERE id=?`, at, id)
	if err != nil {
		return false, fmt.Errorf("update host nebula reported at: %w", err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("update host nebula reported at rows affected: %w", err)
	}
	if rows == 0 {
		return false, ErrNotFound
	}

	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("commit tx: %w", err)
	}
	return changedRows > 0, nil
}

// SetHostNebulaRestartPending marks or clears a pending Nebula restart and
// reports whether the state changed. Marking keeps the time of the first
// report, so the host page shows how long the host has waited.
func (s *SQLiteStore) SetHostNebulaRestartPending(ctx context.Context, id string, pending bool, at time.Time) (bool, error) {
	var result sql.Result
	var err error
	if pending {
		result, err = s.db.ExecContext(ctx,
			`UPDATE hosts SET nebula_restart_pending_at=? WHERE id=? AND nebula_restart_pending_at IS NULL`, at, id)
	} else {
		result, err = s.db.ExecContext(ctx,
			`UPDATE hosts SET nebula_restart_pending_at=NULL WHERE id=? AND nebula_restart_pending_at IS NOT NULL`, id)
	}
	if err != nil {
		return false, fmt.Errorf("set host nebula restart pending: %w", err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("set host nebula restart pending rows affected: %w", err)
	}
	if rows > 0 {
		return true, nil
	}
	var exists int
	err = s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM hosts WHERE id=?)`, id).Scan(&exists)
	if err != nil {
		return false, fmt.Errorf("check host exists: %w", err)
	}
	if exists == 0 {
		return false, ErrNotFound
	}
	return false, nil
}

func (s *SQLiteStore) UpdateHostCert(ctx context.Context, id, fingerprint string, expiresAt time.Time) error {
	result, err := s.db.ExecContext(ctx,
		`UPDATE hosts SET cert_fingerprint=?, cert_expires_at=?, updated_at=? WHERE id=?`,
		fingerprint, expiresAt, time.Now(), id,
	)
	if err != nil {
		return fmt.Errorf("update host cert: %w", err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("update host cert rows affected: %w", err)
	}
	if rows == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *SQLiteStore) UpdateHostStatus(ctx context.Context, id string, status models.HostStatus) error {
	result, err := s.db.ExecContext(ctx,
		`UPDATE hosts SET status=?, updated_at=? WHERE id=?`,
		status, time.Now(), id,
	)
	if err != nil {
		return fmt.Errorf("update host status: %w", err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("update host status rows affected: %w", err)
	}
	if rows == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *SQLiteStore) DeleteHost(ctx context.Context, id string) error {
	result, err := s.db.ExecContext(ctx, `DELETE FROM hosts WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("delete host: %w", err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("delete host rows affected: %w", err)
	}
	if rows == 0 {
		return ErrNotFound
	}
	return nil
}

// BlockHostAndAddToBlocklist is for trusted callers without an operator
// identity. Operator-facing adapters only receive the Store interface and
// must call BlockHostForOperator instead.
func (s *SQLiteStore) BlockHostAndAddToBlocklist(ctx context.Context, id, reason string) (*models.Host, error) {
	return s.blockHostWithLoader(ctx, reason, func(tx *sql.Tx) (*models.Host, error) {
		h, err := s.scanHost(tx.QueryRowContext(ctx, `SELECT `+hostColumns+` FROM hosts WHERE id = ?`, id))
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		if err != nil {
			return nil, fmt.Errorf("get host: %w", err)
		}
		return h, nil
	})
}

// blockHostWithLoader atomically blocks a host and revokes its certificates.
// Every network under the host CA is bumped whenever a fingerprint enters the
// blocklist so every peer under that CA receives a re-rendered config.yml
// carrying the new pki.blocklist entry (GHSA-cm26-5974-52h8). An additional
// bump for enrolled lighthouses is redundant — the single bump below already
// covers blocklist propagation — but the lighthouse-specific path is kept so
// peers also stop directing traffic at the blocked lighthouse.
func (s *SQLiteStore) blockHostWithLoader(ctx context.Context, reason string, load func(*sql.Tx) (*models.Host, error)) (*models.Host, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin tx: %w", err)
	}
	defer func() {
		if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
			slog.Error("rollback", "error", err)
		}
	}()

	h, err := load(tx)
	if err != nil {
		return nil, err
	}

	hostCAChanged, err := revokeHostCertificatesInTx(ctx, tx, h, reason)
	if err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM enrollment_tokens WHERE host_id = ? AND used = 0`, h.ID); err != nil {
		return nil, fmt.Errorf("invalidate enrollment tokens before block: %w", err)
	}

	wasEnrolledLighthouse := h.IsLighthouse && h.Status == models.HostStatusEnrolled

	result, err := tx.ExecContext(ctx,
		`UPDATE hosts SET status=?, updated_at=? WHERE id=?`,
		models.HostStatusBlocked, time.Now(), h.ID,
	)
	if err != nil {
		return nil, fmt.Errorf("update host status: %w", err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return nil, fmt.Errorf("update host status rows affected: %w", err)
	}
	if rows == 0 {
		return nil, ErrNotFound
	}

	if !hostCAChanged && wasEnrolledLighthouse {
		if _, err := tx.ExecContext(ctx,
			`UPDATE networks SET config_version = config_version + 1 WHERE id = ?`,
			h.NetworkID,
		); err != nil {
			return nil, fmt.Errorf("bump config version: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit block host: %w", err)
	}

	h.Status = models.HostStatusBlocked
	return h, nil
}

// UnblockHost atomically marks a blocked host as pending. A finalized mesh
// import can explicitly reauthorize its current identity. Other hosts enroll
// with a new certificate, and all previous certificates stay revoked. It is
// for trusted callers without an operator identity; operator-facing adapters
// must call UnblockHostForOperator instead.
func (s *SQLiteStore) UnblockHost(ctx context.Context, id string) (*models.Host, error) {
	return s.unblockHostWithLoader(ctx, func(tx *sql.Tx) (*models.Host, error) {
		h, err := s.scanHost(tx.QueryRowContext(ctx, `SELECT `+hostColumns+` FROM hosts WHERE id = ?`, id))
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		if err != nil {
			return nil, fmt.Errorf("get host: %w", err)
		}
		return h, nil
	})
}

// unblockHostWithLoader atomically unblocks a host. The loader runs inside the
// transaction, so a caller-supplied authorization check and the state change
// cannot be separated (SEC-TENANT-001).
func (s *SQLiteStore) unblockHostWithLoader(ctx context.Context, load func(*sql.Tx) (*models.Host, error)) (*models.Host, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin tx: %w", err)
	}
	defer func() {
		if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
			slog.Error("rollback", "error", err)
		}
	}()

	h, err := load(tx)
	if err != nil {
		return nil, err
	}

	if h.Status != models.HostStatusBlocked {
		return h, nil
	}

	var imported bool
	if err := tx.QueryRowContext(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM mesh_import_snapshots AS snapshot
			JOIN mesh_imports AS import ON import.id = snapshot.mesh_import_id
			WHERE snapshot.host_id = ? AND import.status = 'finalized'
		)`, h.ID).Scan(&imported); err != nil {
		return nil, fmt.Errorf("check host import for unblock: %w", err)
	}

	if imported && h.CertFingerprint != "" {
		deleted, err := tx.ExecContext(ctx, `DELETE FROM blocklist WHERE fingerprint = ? AND host_id = ? AND ca_id = ?`,
			h.CertFingerprint, h.ID, h.CAID)
		if err != nil {
			return nil, fmt.Errorf("remove from blocklist: %w", err)
		}
		rows, err := deleted.RowsAffected()
		if err != nil {
			return nil, fmt.Errorf("remove from blocklist rows affected: %w", err)
		}
		if rows > 0 {
			if err := bumpNetworkConfigVersionsForCA(ctx, tx, h.CAID, h.NetworkID); err != nil {
				return nil, fmt.Errorf("bump CA network config versions: %w", err)
			}
		}
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM enrollment_tokens WHERE host_id = ? AND used = 0`, h.ID); err != nil {
		return nil, fmt.Errorf("invalidate enrollment tokens before unblock: %w", err)
	}
	if !imported {
		if _, err := revokeHostCertificatesInTx(ctx, tx, h, "host unblocked for enrollment"); err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE certificates SET is_current = 0 WHERE host_id = ? AND is_current = 1`, h.ID); err != nil {
			return nil, fmt.Errorf("retire certificate before enrollment: %w", err)
		}
	}

	if _, err := tx.ExecContext(ctx, `UPDATE hosts SET
		status = ?, updated_at = ?,
		cert_fingerprint = CASE WHEN ? THEN cert_fingerprint ELSE NULL END,
		cert_expires_at = CASE WHEN ? THEN cert_expires_at ELSE NULL END,
		signing_pub_pem = CASE WHEN ? THEN signing_pub_pem ELSE NULL END,
		prev_cert_fingerprint = NULL, cert_rotated_at = NULL
		WHERE id = ?`, models.HostStatusPending, time.Now(), imported, imported, imported, h.ID); err != nil {
		return nil, fmt.Errorf("unblock host: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit unblock host: %w", err)
	}

	h.Status = models.HostStatusPending
	h.PrevCertFingerprint = ""
	h.CertRotatedAt = nil
	if !imported {
		h.CertFingerprint = ""
		h.CertExpiresAt = nil
		h.SigningPubPEM = ""
	}
	return h, nil
}

// DeleteHostAndBlockCert atomically deletes a host and revokes its certificates.
// It is for trusted callers without an operator identity. Operator-facing
// adapters must call DeleteHostForOperator instead.
func (s *SQLiteStore) DeleteHostAndBlockCert(ctx context.Context, id, reason string) error {
	_, err := s.deleteHostWithLoader(ctx, reason, func(tx *sql.Tx) (*models.Host, error) {
		h, err := s.scanHost(tx.QueryRowContext(ctx, `SELECT `+hostColumns+` FROM hosts WHERE id = ?`, id))
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		if err != nil {
			return nil, fmt.Errorf("get host: %w", err)
		}
		return h, nil
	})
	return err
}

// deleteHostWithLoader atomically deletes a host and revokes its certificates.
// Every network under the host CA is bumped whenever a fingerprint enters the
// blocklist so peers receive the updated pki.blocklist (GHSA-cm26-5974-52h8).
// The loader runs inside the transaction, so a caller-supplied authorization
// check and the mutation cannot be separated (SEC-TENANT-001).
func (s *SQLiteStore) deleteHostWithLoader(ctx context.Context, reason string, load func(*sql.Tx) (*models.Host, error)) (*models.Host, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin tx: %w", err)
	}
	defer func() {
		if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
			slog.Error("rollback", "error", err)
		}
	}()

	h, err := load(tx)
	if err != nil {
		return nil, err
	}

	hostCAChanged, err := revokeHostCertificatesInTx(ctx, tx, h, reason)
	if err != nil {
		return nil, err
	}

	wasEnrolledLighthouse := h.IsLighthouse && h.Status == models.HostStatusEnrolled

	result, err := tx.ExecContext(ctx, `DELETE FROM hosts WHERE id = ?`, h.ID)
	if err != nil {
		return nil, fmt.Errorf("delete host: %w", err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return nil, fmt.Errorf("delete host rows affected: %w", err)
	}
	if rows == 0 {
		return nil, ErrNotFound
	}

	if !hostCAChanged && wasEnrolledLighthouse {
		if _, err := tx.ExecContext(ctx,
			`UPDATE networks SET config_version = config_version + 1 WHERE id = ?`,
			h.NetworkID,
		); err != nil {
			return nil, fmt.Errorf("bump config version: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit delete host: %w", err)
	}
	return h, nil
}

func bumpNetworkConfigVersionsForCA(ctx context.Context, tx *sql.Tx, caID, hostNetworkID string) error {
	// Peers under the predecessor trust this active successor too. Include
	// legacy CA-less networks by their hosts, retaining the original fallback.
	_, err := tx.ExecContext(ctx, `
		WITH predecessor(id) AS (
			SELECT parent.id FROM cas child JOIN cas parent ON child.predecessor_id = parent.id
			WHERE child.id = ? AND child.status = ? AND child.owner_operator_id = parent.owner_operator_id
		)
		UPDATE networks SET config_version = config_version + 1
		WHERE ca_id = ? OR ca_id IN (SELECT id FROM predecessor)
		   OR ((ca_id IS NULL OR ca_id = '') AND (id = ? OR EXISTS (
			SELECT 1 FROM hosts WHERE network_id = networks.id AND ca_id IN (SELECT id FROM predecessor)
		   )))`, caID, models.CAStatusActive, caID, hostNetworkID)
	return err
}

// --- Agent authorization (ADR 0004) ---

// SetPrevFingerprint records the previous cert fingerprint and the rotation
// timestamp on the host row. Called from SaveCertificateAndUpdateHostCert
// before the new fingerprint is written so the overlap window is preserved.
func (s *SQLiteStore) SetPrevFingerprint(ctx context.Context, hostID, prev string, rotatedAt time.Time) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE hosts SET prev_cert_fingerprint = ?, cert_rotated_at = ?, updated_at = ? WHERE id = ?`,
		prev, rotatedAt, time.Now(), hostID,
	)
	if err != nil {
		return fmt.Errorf("set prev fingerprint: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("set prev fingerprint rows affected: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// ClearPrevFingerprint drops the rotation overlap state once the agent has
// successfully polled under the new fingerprint or the wall-clock window
// expired.
func (s *SQLiteStore) ClearPrevFingerprint(ctx context.Context, hostID string) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE hosts SET prev_cert_fingerprint = NULL, cert_rotated_at = NULL, updated_at = ? WHERE id = ?`,
		time.Now(), hostID,
	)
	if err != nil {
		return fmt.Errorf("clear prev fingerprint: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("clear prev fingerprint rows affected: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// SetPendingRekey flips the pending_rekey flag atomically. If the flag is
// already set on this host the call returns ErrRekeyAlreadyPending so a
// duplicate force-rotate request can be rejected with 409.
func (s *SQLiteStore) SetPendingRekey(ctx context.Context, hostID string) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE hosts SET pending_rekey = 1, updated_at = ? WHERE id = ? AND pending_rekey = 0`,
		time.Now(), hostID,
	)
	if err != nil {
		return fmt.Errorf("set pending rekey: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("set pending rekey rows affected: %w", err)
	}
	if n == 0 {
		// Either the host does not exist or pending_rekey is already 1.
		// Distinguish by re-reading the row.
		var exists int
		row := s.db.QueryRowContext(ctx, `SELECT 1 FROM hosts WHERE id = ?`, hostID)
		if err := row.Scan(&exists); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return fmt.Errorf("scan host existence: %w", err)
		}
		return ErrRekeyAlreadyPending
	}
	return nil
}

// ClearPendingRekey resets the pending_rekey flag, typically after the agent
// has redeemed the rekey token and the new keypair has been bound to the
// existing host row.
func (s *SQLiteStore) ClearPendingRekey(ctx context.Context, hostID string) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE hosts SET pending_rekey = 0, updated_at = ? WHERE id = ?`,
		time.Now(), hostID,
	)
	if err != nil {
		return fmt.Errorf("clear pending rekey: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("clear pending rekey rows affected: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// UpdateHostSigningPub stores the Ed25519 PEM public key bound to the host's
// signing identity at enrollment / re-enrollment time.
func (s *SQLiteStore) UpdateHostSigningPub(ctx context.Context, hostID, signingPubPEM string) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE hosts SET signing_pub_pem = ?, updated_at = ? WHERE id = ?`,
		signingPubPEM, time.Now(), hostID,
	)
	if err != nil {
		return fmt.Errorf("update signing pub: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("update signing pub rows affected: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// --- Enrollment Tokens ---

// CreateHostAndToken atomically creates a host and its enrollment token.
func (s *SQLiteStore) CreateHostAndToken(ctx context.Context, h *models.Host, t *models.EnrollmentToken, rawToken string) error {
	if h == nil || t == nil {
		return fmt.Errorf("host and enrollment token are required")
	}
	tokenHash, err := s.credentialDigest(credentialhash.PurposeEnrollmentToken, rawToken)
	if err != nil {
		return err
	}
	t.TokenHash = tokenHash
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	defer func() {
		if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
			slog.Error("rollback", "error", err)
		}
	}()

	groupsJSON, err := json.Marshal(h.Groups)
	if err != nil {
		return fmt.Errorf("marshal groups: %w", err)
	}
	advancedJSON, err := marshalAdvanced(h.Advanced)
	if err != nil {
		return err
	}
	unsafeNetworksJSON := marshalUnsafeNetworks(h.UnsafeNetworks)

	result, err := tx.ExecContext(ctx,
		`INSERT INTO hosts (id, network_id, name, groups_json, role, is_lighthouse, is_relay, public_ip, listen_port, status, created_at, updated_at, advanced_json, ca_id, kind, variant, unsafe_networks_json)
		 SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
		 WHERE NOT EXISTS (
			SELECT 1 FROM mesh_imports WHERE network_id = ? AND status = ?
		 )`,
		h.ID, h.NetworkID, h.Name, string(groupsJSON),
		h.Role, h.IsLighthouse, h.IsRelay, h.PublicIP, h.ListenPort,
		h.Status, h.CreatedAt, h.UpdatedAt, advancedJSON, h.CAID,
		string(h.Kind), string(h.Variant), unsafeNetworksJSON,
		h.NetworkID, models.MeshImportStatusCollecting,
	)
	if err != nil {
		// A unique violation here is almost certainly the name, since
		// UNIQUE(network_id, name) is the table's only unique index today —
		// but confirm it instead of assuming. Were a later migration to add
		// another unique index, guessing would blame the name for an
		// unrelated failure; unconfirmed, the raw error stands and the caller
		// reports a server fault, which is the honest answer. Non-constraint
		// failures stay clear of this path entirely (a full disk raises
		// SQLITE_FULL, not SQLITE_CONSTRAINT_UNIQUE). Overlay-address
		// collisions are separate: setHostAddresses maps those to ErrIPTaken.
		if isSQLiteUniqueViolation(err) {
			if taken, lookupErr := hostNameTaken(ctx, tx, h.NetworkID, h.Name, h.ID); lookupErr == nil && taken {
				return fmt.Errorf("host name %q: %w", h.Name, ErrDuplicateEntry)
			}
		}
		return fmt.Errorf("insert host: %w", err)
	}
	if rows, err := result.RowsAffected(); err != nil {
		return fmt.Errorf("insert host rows: %w", err)
	} else if rows == 0 {
		return ErrMeshImportInProgress
	}

	if err := s.setHostAddresses(ctx, tx, h.ID, h.NetworkID, h.NebulaIPs); err != nil {
		return err
	}

	_, err = tx.ExecContext(ctx,
		`INSERT INTO enrollment_tokens (id, host_id, token_hash, used, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		t.ID, t.HostID, tokenHash, false, t.ExpiresAt, t.CreatedAt,
	)
	if err != nil {
		return fmt.Errorf("insert token: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit create host and token: %w", err)
	}
	return nil
}

func (s *SQLiteStore) CreateToken(ctx context.Context, t *models.EnrollmentToken, rawToken string) error {
	if t == nil {
		return fmt.Errorf("enrollment token is required")
	}
	tokenHash, err := s.credentialDigest(credentialhash.PurposeEnrollmentToken, rawToken)
	if err != nil {
		return err
	}
	t.TokenHash = tokenHash
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO enrollment_tokens (id, host_id, token_hash, used, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		t.ID, t.HostID, tokenHash, false, t.ExpiresAt, t.CreatedAt,
	)
	if err != nil {
		return fmt.Errorf("insert token: %w", err)
	}
	return nil
}

// CreateTokenForHost atomically invalidates any active enrollment tokens for
// the host and writes a fresh single-use one. Used by the regenerate-token
// and reenroll flows (ADR 0004) where the host row must be preserved.
// The `token` argument is the raw value handed back to the caller; the store
// only ever persists its keyed verifier (SEC-CREDENTIAL-001).
func (s *SQLiteStore) CreateTokenForHost(ctx context.Context, hostID, token string, expiresAt time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	defer func() {
		if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
			slog.Error("rollback", "error", err)
		}
	}()

	if err := s.replaceEnrollmentTokenInTx(ctx, tx, hostID, token, expiresAt, false); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit create token: %w", err)
	}
	return nil
}

// CreateRekeyTokenIfPending lets a poll supersede another poll, never a live
// operator token. Check the certificate again in case recovery already finished.
func (s *SQLiteStore) CreateRekeyTokenIfPending(ctx context.Context, host *models.Host, token string, expiresAt time.Time) (bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()

	var manualExpiry sql.NullTime
	err = tx.QueryRowContext(ctx, `SELECT t.expires_at FROM hosts h
		LEFT JOIN enrollment_tokens t ON t.host_id = h.id AND t.used = 0 AND t.automatic_rekey = 0
		WHERE h.id = ? AND h.pending_rekey = 1 AND h.status = ? AND h.cert_fingerprint = ?`,
		host.ID, models.HostStatusEnrolled, host.CertFingerprint).Scan(&manualExpiry)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("check pending rekey: %w", err)
	}
	if manualExpiry.Valid && !time.Now().After(manualExpiry.Time) {
		return false, nil
	}
	if err := s.replaceEnrollmentTokenInTx(ctx, tx, host.ID, token, expiresAt, true); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

func (s *SQLiteStore) replaceEnrollmentTokenInTx(ctx context.Context, tx *sql.Tx, hostID, token string, expiresAt time.Time, automatic bool) error {
	tokenHash, err := s.credentialDigest(credentialhash.PurposeEnrollmentToken, token)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM enrollment_tokens WHERE host_id = ? AND used = 0`, hostID); err != nil {
		return fmt.Errorf("delete previous tokens: %w", err)
	}
	now := time.Now()
	id := fmt.Sprintf("etok_%d", now.UnixNano())
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO enrollment_tokens (id, host_id, token_hash, used, expires_at, created_at, automatic_rekey) VALUES (?, ?, ?, 0, ?, ?, ?)`,
		id, hostID, tokenHash, expiresAt, now, automatic,
	); err != nil {
		return fmt.Errorf("insert token: %w", err)
	}
	return nil
}

// GetEnrollmentToken resolves a raw enrollment token by its keyed verifier
// WITHOUT consuming it, applying the same validity checks as ConsumeToken
// (ErrNotFound / ErrTokenUsed / ErrTokenExpired). It lets the enrollment handler
// resolve the target host and fail fast before the expensive CA signature; the
// actual single-use consume then happens atomically with the certificate save
// in ConsumeTokenAndEnrollHost.
func (s *SQLiteStore) GetEnrollmentToken(ctx context.Context, token string) (*models.EnrollmentToken, error) {
	tokenHash, err := s.credentialDigest(credentialhash.PurposeEnrollmentToken, token)
	if err != nil {
		return nil, err
	}
	t := &models.EnrollmentToken{}
	err = s.db.QueryRowContext(ctx,
		`SELECT id, host_id, token_hash, used, expires_at, created_at FROM enrollment_tokens WHERE token_hash = ?`,
		tokenHash,
	).Scan(&t.ID, &t.HostID, &t.TokenHash, &t.Used, &t.ExpiresAt, &t.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get enrollment token: %w", err)
	}
	if t.Used {
		return nil, ErrTokenUsed
	}
	if time.Now().After(t.ExpiresAt) {
		return nil, ErrTokenExpired
	}
	return t, nil
}

// ConsumeToken accepts the raw token from the caller, derives its keyed
// verifier, and marks the matching row used on success.
func (s *SQLiteStore) ConsumeToken(ctx context.Context, token string) (*models.EnrollmentToken, error) {
	tokenHash, err := s.credentialDigest(credentialhash.PurposeEnrollmentToken, token)
	if err != nil {
		return nil, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin tx: %w", err)
	}
	defer func() {
		if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
			slog.Error("rollback", "error", err)
		}
	}()

	t := &models.EnrollmentToken{}
	err = tx.QueryRowContext(ctx,
		`SELECT id, host_id, token_hash, used, expires_at, created_at FROM enrollment_tokens WHERE token_hash = ?`,
		tokenHash,
	).Scan(&t.ID, &t.HostID, &t.TokenHash, &t.Used, &t.ExpiresAt, &t.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get token: %w", err)
	}

	if t.Used {
		return nil, ErrTokenUsed
	}
	if time.Now().After(t.ExpiresAt) {
		return nil, ErrTokenExpired
	}

	now := time.Now()
	// Couple the used==0 check into the write itself rather than relying on
	// the SELECT above plus WAL snapshot semantics. If a racing transaction
	// consumed the token between our SELECT and here, RowsAffected is 0 and we
	// surface ErrTokenUsed instead of an opaque error — and the guard survives
	// a future journal-mode / driver change. Mirrors ConsumeTokenAndEnrollHost.
	res, err := tx.ExecContext(ctx, `UPDATE enrollment_tokens SET used = 1, used_at = ? WHERE id = ? AND used = 0`, now, t.ID)
	if err != nil {
		return nil, fmt.Errorf("consume token: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return nil, fmt.Errorf("consume token rows affected: %w", err)
	}
	if n == 0 {
		return nil, ErrTokenUsed
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit: %w", err)
	}

	t.Used = true
	t.UsedAt = &now
	return t, nil
}

// --- Certificates ---

func (s *SQLiteStore) SaveCertificate(ctx context.Context, hostID string, certPEM []byte, fp string, notBefore, notAfter time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	defer func() {
		if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
			slog.Error("rollback", "error", err)
		}
	}()

	if err := s.saveCertificateInTx(ctx, tx, hostID, fp, certPEM, notBefore, notAfter); err != nil {
		return err
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit save certificate: %w", err)
	}
	return nil
}

// SaveCertificateAndEnrollHost atomically saves a certificate and marks the host
// as enrolled. Used by token-less enrollment paths (e.g. mobile-bundle
// generation). The agent token flow uses ConsumeTokenAndEnrollHost, which folds
// the single-use token consume into the same transaction.
func (s *SQLiteStore) SaveCertificateAndEnrollHost(ctx context.Context, hostID string, certPEM []byte, fp string, notBefore, notAfter time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	defer func() {
		if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
			slog.Error("rollback", "error", err)
		}
	}()

	if err := s.enrollHostInTx(ctx, tx, hostID, certPEM, fp, notBefore, notAfter, nil); err != nil {
		return err
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit enroll host: %w", err)
	}
	return nil
}

// SaveCertificateIfIssuanceAllowed rechecks Host and owner state, replaces the
// mobile certificate, and revokes its predecessors in one transaction. The
// render callback must only use its inputs and must not call into the store.
func (s *SQLiteStore) SaveCertificateIfIssuanceAllowed(
	ctx context.Context, expectedHost *models.Host,
	certPEM []byte, fp string, notBefore, notAfter time.Time, render func([]string) error,
) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	defer func() {
		if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
			slog.Error("rollback", "error", err)
		}
	}()

	hostID := expectedHost.ID
	host, err := s.scanHost(tx.QueryRowContext(ctx, `SELECT `+hostColumns+` FROM hosts WHERE id = ?`, hostID))
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("get host for mobile certificate issuance: %w", err)
	}
	var ownerStatus models.OperatorStatus
	err = tx.QueryRowContext(ctx, `
		SELECT o.status FROM cas c JOIN operators o ON o.id = c.owner_operator_id
		WHERE c.id = ?`, host.CAID).Scan(&ownerStatus)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("get issuance state: %w", err)
	}
	if host.Kind != models.HostKindMobile || host.Status != expectedHost.Status ||
		(host.Status != models.HostStatusPending && host.Status != models.HostStatusEnrolled) ||
		host.CAID != expectedHost.CAID || host.NetworkID != expectedHost.NetworkID ||
		host.CertFingerprint != expectedHost.CertFingerprint ||
		ownerStatus != models.OperatorStatusActive {
		return ErrIssuanceNotAllowed
	}
	host.NebulaIPs, err = queryHostAddresses(ctx, tx, hostID)
	if err != nil {
		return fmt.Errorf("get mobile host addresses for issuance: %w", err)
	}
	if models.CertIdentityChanged(expectedHost, host) {
		return ErrIssuanceNotAllowed
	}

	if _, err := revokeHostCertificatesInTx(ctx, tx, host, "mobile bundle regenerated"); err != nil {
		return err
	}
	if host.Status == models.HostStatusPending {
		err = s.enrollHostInTx(ctx, tx, hostID, certPEM, fp, notBefore, notAfter, nil)
	} else {
		err = s.updateHostCertificateInTx(ctx, tx, hostID, certPEM, fp, notBefore, notAfter, false)
	}
	if err != nil {
		return err
	}
	blocklist, err := getBlocklistForCA(ctx, tx, host.CAID)
	if err != nil {
		return fmt.Errorf("get blocklist for mobile bundle: %w", err)
	}
	if err := render(blocklist); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit authorized certificate: %w", err)
	}
	return nil
}

// enrollHostInTx saves a freshly-signed certificate and flips the host to
// enrolled within an existing transaction. If the host has role=lighthouse, the
// network's config_version is bumped so peer agents pick up the new lighthouse
// on their next poll. Shared by SaveCertificateAndEnrollHost (token-less paths)
// and ConsumeTokenAndEnrollHost (agent enrollment, which also consumes the
// enrollment token in the same transaction).
func (s *SQLiteStore) enrollHostInTx(ctx context.Context, tx *sql.Tx, hostID string, certPEM []byte, fp string, notBefore, notAfter time.Time, signedIdentity *models.CertificateIdentity) error {
	state, err := s.loadEnrollmentHostStateInTx(ctx, tx, hostID)
	if err != nil {
		return err
	}

	// Enrollment signs outside the transaction, so a host PATCH can commit
	// certificate-bound fields while the signer is working. The token must not
	// let that older certificate clear the rekey requested by the PATCH
	// (SEC-PERSIST-001). Persisting the certificate is safe because the retained
	// flag makes the next poll request another re-enrollment for the durable
	// identity.
	preservePendingRekey := signedIdentity != nil && !signedIdentity.Equal(state.identity)

	if err := s.saveCertificateInTx(ctx, tx, hostID, fp, certPEM, notBefore, notAfter); err != nil {
		return err
	}

	// Enrollment replaces the identity instead of preserving renewal overlap.
	//
	// pending_rekey clears here, in the same transaction as the certificate it
	// was asking for. If certificate-bound fields changed after signing, retain
	// it instead: that certificate does not satisfy the newer host identity.
	result, err := tx.ExecContext(ctx,
		`UPDATE hosts SET status=?, cert_fingerprint=?, cert_expires_at=?, pending_rekey=?, updated_at=?,
			prev_cert_fingerprint=NULL, cert_rotated_at=NULL WHERE id=?`,
		models.HostStatusEnrolled, fp, notAfter, preservePendingRekey, time.Now(), hostID,
	)
	if err != nil {
		return fmt.Errorf("update host: %w", err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("update host rows affected: %w", err)
	}
	if rows == 0 {
		return ErrNotFound
	}

	if state.isLighthouse {
		if _, err := tx.ExecContext(ctx,
			`UPDATE networks SET config_version = config_version + 1 WHERE id = ?`,
			state.networkID,
		); err != nil {
			return fmt.Errorf("bump config version: %w", err)
		}
	}
	return nil
}

type enrollmentHostState struct {
	isLighthouse bool
	networkID    string
	identity     models.CertificateIdentity
}

// loadEnrollmentHostStateInTx retrieves the fields enrollment must check and
// update while holding the same transaction that consumes the enrollment token.
func (s *SQLiteStore) loadEnrollmentHostStateInTx(ctx context.Context, tx *sql.Tx, hostID string) (enrollmentHostState, error) {
	var state enrollmentHostState
	var groupsJSON string
	var unsafeNetworksJSON string
	var status models.HostStatus
	err := tx.QueryRowContext(ctx,
		`SELECT status, is_lighthouse, network_id, name, groups_json, unsafe_networks_json FROM hosts WHERE id = ?`, hostID,
	).Scan(&status, &state.isLighthouse, &state.networkID, &state.identity.Name, &groupsJSON, &unsafeNetworksJSON)
	if errors.Is(err, sql.ErrNoRows) {
		return enrollmentHostState{}, ErrNotFound
	}
	if err != nil {
		return enrollmentHostState{}, fmt.Errorf("get enrollment host state: %w", err)
	}
	if status == models.HostStatusBlocked {
		return enrollmentHostState{}, ErrIssuanceNotAllowed
	}
	if err := json.Unmarshal([]byte(groupsJSON), &state.identity.Groups); err != nil {
		return enrollmentHostState{}, fmt.Errorf("unmarshal host groups for enrollment: %w", err)
	}
	if err := json.Unmarshal([]byte(unsafeNetworksJSON), &state.identity.UnsafeNetworks); err != nil {
		return enrollmentHostState{}, fmt.Errorf("unmarshal host unsafe networks for enrollment: %w", err)
	}
	addrs, err := queryHostAddresses(ctx, tx, hostID)
	if err != nil {
		return enrollmentHostState{}, fmt.Errorf("get host addresses for enrollment: %w", err)
	}
	state.identity.NebulaIPs = addrs
	return state, nil
}

// ConsumeTokenAndEnrollHost atomically consumes the single-use enrollment token
// and enrolls the host with its freshly-signed certificate in one transaction,
// so the token is marked used IFF the certificate is persisted and the host
// enrolled. A transient failure anywhere in the caller before this call (CA
// signing error, DB blip) therefore leaves the token usable for a clean retry,
// while a concurrent second enrollment racing the same token loses the used=0
// CAS and receives ErrTokenUsed -- preserving single-use. This closes the
// burn-on-failure window left by consuming the token up front in its own
// transaction. The caller is expected to have validated the token via
// GetEnrollmentToken first, so a zero-row CAS here means the race was lost.
func (s *SQLiteStore) ConsumeTokenAndEnrollHost(ctx context.Context, hostID, token string, certPEM []byte, fp string, notBefore, notAfter time.Time) error {
	return s.enrollHostWithConsumedToken(ctx, hostID, token, certPEM, fp, notBefore, notAfter, "", nil, nil, nil)
}

func (s *SQLiteStore) ConsumeTokenAndEnrollHostWithProfile(
	ctx context.Context, hostID, token string, certPEM []byte, fp string,
	notBefore, notAfter time.Time, signingPubPEM string, profile models.AgentProfile, signedIdentity *models.CertificateIdentity,
) (int, error) {
	if signingPubPEM == "" {
		return 0, errors.New("signing public key is required")
	}
	if err := profile.Validate(); err != nil {
		return 0, err
	}
	var configVersion int
	err := s.enrollHostWithConsumedToken(ctx, hostID, token, certPEM, fp, notBefore, notAfter, signingPubPEM, &profile, &configVersion, signedIdentity)
	return configVersion, err
}

func (s *SQLiteStore) enrollHostWithConsumedToken(
	ctx context.Context, hostID, token string, certPEM []byte, fp string,
	notBefore, notAfter time.Time, signingPubPEM string, profile *models.AgentProfile, configVersion *int, signedIdentity *models.CertificateIdentity,
) error {
	tokenHash, err := s.credentialDigest(credentialhash.PurposeEnrollmentToken, token)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	defer func() {
		if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
			slog.Error("rollback", "error", err)
		}
	}()

	res, err := tx.ExecContext(ctx,
		`UPDATE enrollment_tokens SET used = 1, used_at = ? WHERE token_hash = ? AND used = 0`,
		time.Now(), tokenHash,
	)
	if err != nil {
		return fmt.Errorf("consume token: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("consume token rows affected: %w", err)
	}
	if n == 0 {
		return ErrTokenUsed
	}

	// Revoke the old identity before enrolling; a failed replacement rolls back both writes and the token.
	host, err := s.scanHost(tx.QueryRowContext(ctx, `SELECT `+hostColumns+` FROM hosts WHERE id = ?`, hostID))
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("get host for enrollment revocation: %w", err)
	}
	if fp == host.CertFingerprint || fp == host.PrevCertFingerprint {
		return errors.New("enrollment requires a replacement certificate")
	}
	if _, err := revokeHostCertificatesInTx(ctx, tx, host, "host re-enrolled"); err != nil {
		return err
	}

	if err := s.enrollHostInTx(ctx, tx, hostID, certPEM, fp, notBefore, notAfter, signedIdentity); err != nil {
		return err
	}
	if profile != nil {
		now := time.Now()
		var networkVersion int
		if err := tx.QueryRowContext(ctx, `SELECT n.config_version FROM hosts h JOIN networks n ON n.id = h.network_id WHERE h.id = ?`, hostID).Scan(&networkVersion); err != nil {
			return fmt.Errorf("get enrollment network version: %w", err)
		}
		if configVersion != nil {
			*configVersion = networkVersion
		}
		pendingVersion := 0
		if profile.ConfigAckV1 {
			pendingVersion = networkVersion
		}
		result, err := tx.ExecContext(ctx, `UPDATE hosts SET signing_pub_pem = ?,
			config_version = CASE WHEN ? THEN config_version ELSE ? END,
			updated_at = ? WHERE id = ?`, signingPubPEM, profile.ConfigAckV1, networkVersion, now, hostID)
		if err != nil {
			return fmt.Errorf("bind enrollment signing identity: %w", err)
		}
		if rows, err := result.RowsAffected(); err != nil || rows == 0 {
			if err != nil {
				return fmt.Errorf("bind enrollment signing identity rows affected: %w", err)
			}
			return ErrNotFound
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO host_agent_profiles (
			host_id, mesh_import_id, nebula_config_path, nebula_ca_path,
			nebula_cert_path, nebula_key_path, config_ack_v1, pending_config_version,
			created_at, updated_at
		) VALUES (?, NULL, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(host_id) DO UPDATE SET
			nebula_config_path = excluded.nebula_config_path,
			nebula_ca_path = excluded.nebula_ca_path,
			nebula_cert_path = excluded.nebula_cert_path,
			nebula_key_path = excluded.nebula_key_path,
			config_ack_v1 = excluded.config_ack_v1,
			pending_config_version = excluded.pending_config_version,
			updated_at = excluded.updated_at`,
			hostID, profile.NebulaConfigPath, profile.NebulaCAPath, profile.NebulaCertPath,
			profile.NebulaKeyPath, profile.ConfigAckV1, pendingVersion, now, now); err != nil {
			return fmt.Errorf("store enrollment agent profile: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit consume and enroll: %w", err)
	}
	return nil
}

// SaveCertificateAndUpdateHostCert atomically saves a certificate and
// updates the host's cert metadata if the signing certificate is still
// current, the host remains unblocked, and the identity carried in the
// certificate still matches the durable host. The previous fingerprint
// is parked in prev_cert_fingerprint with cert_rotated_at = now() so the
// poll handler can accept either fingerprint during the rotation overlap
// window (ADR 0004 §7.1).
func (s *SQLiteStore) SaveCertificateAndUpdateHostCert(ctx context.Context, hostID, signedFrom string, certPEM []byte, fp string, notBefore, notAfter time.Time, signedIdentity *models.CertificateIdentity) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	defer func() {
		if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
			slog.Error("rollback", "error", err)
		}
	}()

	var status models.HostStatus
	var current string
	err = tx.QueryRowContext(ctx, `SELECT h.status, COALESCE((
		SELECT fingerprint FROM certificates WHERE host_id = h.id AND is_current = 1 LIMIT 1
	), '') FROM hosts h WHERE h.id = ?`, hostID).Scan(&status, &current)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("check current host certificate before rotation: %w", err)
	}
	state, err := s.loadEnrollmentHostStateInTx(ctx, tx, hostID)
	if err != nil {
		return err
	}
	if status == models.HostStatusBlocked || current != signedFrom ||
		(signedIdentity != nil && !signedIdentity.Equal(state.identity)) {
		return ErrIssuanceNotAllowed
	}

	if err := s.updateHostCertificateInTx(ctx, tx, hostID, certPEM, fp, notBefore, notAfter, true); err != nil {
		return err
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit update host cert: %w", err)
	}
	return nil
}

func (s *SQLiteStore) updateHostCertificateInTx(
	ctx context.Context, tx *sql.Tx, hostID string,
	certPEM []byte, fp string, notBefore, notAfter time.Time, preserveOverlap bool,
) error {
	if err := s.saveCertificateInTx(ctx, tx, hostID, fp, certPEM, notBefore, notAfter); err != nil {
		return err
	}

	now := time.Now()
	// Park the prior fingerprint (only when it actually differs from the
	// new one). Same-key rotation handing back the same fingerprint should
	// not populate prev_cert_fingerprint; the agent's poll continues to
	// match on cert_fingerprint.
	result, err := tx.ExecContext(ctx,
		`UPDATE hosts SET
			prev_cert_fingerprint = CASE
				WHEN NOT ? THEN NULL
				WHEN cert_fingerprint IS NULL OR cert_fingerprint = '' OR cert_fingerprint = ? THEN prev_cert_fingerprint
				ELSE cert_fingerprint
			END,
			cert_rotated_at = CASE
				WHEN NOT ? THEN NULL
				WHEN cert_fingerprint IS NULL OR cert_fingerprint = '' OR cert_fingerprint = ? THEN cert_rotated_at
				ELSE ?
			END,
			cert_fingerprint = ?,
			cert_expires_at  = ?,
			updated_at       = ?
		 WHERE id = ?`,
		preserveOverlap, fp, preserveOverlap, fp, now, fp, notAfter, now, hostID,
	)
	if err != nil {
		return fmt.Errorf("update host cert: %w", err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("update host cert rows affected: %w", err)
	}
	if rows == 0 {
		return ErrNotFound
	}
	return nil
}

// saveCertificateInTx saves a certificate within an existing transaction.
func (s *SQLiteStore) saveCertificateInTx(ctx context.Context, tx *sql.Tx, hostID, fp string, certPEM []byte, notBefore, notAfter time.Time) error {
	// Recheck the issuer in the transaction that publishes the certificate.
	var caID string
	var retired bool
	if err := tx.QueryRowContext(ctx, `SELECT h.ca_id, EXISTS (
		SELECT 1 FROM cas c WHERE c.id = h.ca_id AND c.status = ?
	) FROM hosts h WHERE h.id = ?`, models.CAStatusRetired, hostID).Scan(&caID, &retired); err != nil {
		return fmt.Errorf("get issuer state for cert insert: %w", err)
	}
	if retired {
		return ErrCARetired
	}
	if _, err := tx.ExecContext(ctx, `UPDATE certificates SET is_current = 0 WHERE host_id = ?`, hostID); err != nil {
		return fmt.Errorf("unmark current: %w", err)
	}

	prefix := hostID
	if len(prefix) > 8 {
		prefix = prefix[:8]
	}
	id := fmt.Sprintf("cert_%s_%d", prefix, time.Now().UnixNano())
	_, err := tx.ExecContext(ctx,
		`INSERT INTO certificates (id, host_id, ca_id, fingerprint, pem, not_before, not_after, is_current, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?)`,
		id, hostID, caID, fp, string(certPEM), notBefore, notAfter, time.Now(),
	)
	if err != nil {
		return fmt.Errorf("insert certificate: %w", err)
	}
	return nil
}

func (s *SQLiteStore) GetCurrentCertificate(ctx context.Context, hostID string) ([]byte, error) {
	var pem string
	err := s.db.QueryRowContext(ctx,
		`SELECT pem FROM certificates WHERE host_id = ? AND is_current = 1`, hostID,
	).Scan(&pem)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get certificate: %w", err)
	}
	return []byte(pem), nil
}

func (s *SQLiteStore) GetCertificateInfo(ctx context.Context, hostID string) (*models.CertificateInfo, error) {
	ci := &models.CertificateInfo{}
	err := s.db.QueryRowContext(ctx,
		`SELECT id, host_id, fingerprint, pem, not_before, not_after, is_current, created_at
		 FROM certificates WHERE host_id = ? AND is_current = 1`, hostID,
	).Scan(&ci.ID, &ci.HostID, &ci.Fingerprint, &ci.PEM, &ci.NotBefore, &ci.NotAfter, &ci.IsCurrent, &ci.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get cert info: %w", err)
	}
	return ci, nil
}

func (s *SQLiteStore) ListEnrolledHostCerts(ctx context.Context) ([]*models.CertificateInfo, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT c.id, c.host_id, c.fingerprint, c.pem, c.not_before, c.not_after, c.is_current, c.created_at
		 FROM certificates c
		 JOIN hosts h ON h.id = c.host_id
		 WHERE c.is_current = 1 AND h.status = 'enrolled'`)
	if err != nil {
		return nil, fmt.Errorf("list enrolled certs: %w", err)
	}
	defer func() {
		if err := rows.Close(); err != nil {
			slog.Error("close rows", "error", err)
		}
	}()

	result := make([]*models.CertificateInfo, 0)
	for rows.Next() {
		ci := &models.CertificateInfo{}
		if err := rows.Scan(&ci.ID, &ci.HostID, &ci.Fingerprint, &ci.PEM, &ci.NotBefore, &ci.NotAfter, &ci.IsCurrent, &ci.CreatedAt); err != nil {
			return nil, fmt.Errorf("scan cert: %w", err)
		}
		result = append(result, ci)
	}
	return result, rows.Err()
}

// --- Blocklist ---

func (s *SQLiteStore) AddToBlocklist(ctx context.Context, fingerprint, hostID, reason string) error {
	var hostIDVal any
	if hostID != "" {
		hostIDVal = hostID
	}
	// Resolve ca_id from the host so the entry is CA-scoped (#203). When hostID
	// is empty the subquery yields NULL → COALESCE keeps it '' (broadcast).
	_, err := s.db.ExecContext(ctx,
		`INSERT OR REPLACE INTO blocklist (fingerprint, host_id, reason, created_at, ca_id)
		 VALUES (?, ?, ?, ?, COALESCE((SELECT ca_id FROM hosts WHERE id = ?), ''))`,
		fingerprint, hostIDVal, reason, time.Now(), hostIDVal,
	)
	if err != nil {
		return fmt.Errorf("add to blocklist: %w", err)
	}
	return nil
}

func (s *SQLiteStore) RemoveFromBlocklist(ctx context.Context, fingerprint string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM blocklist WHERE fingerprint = ?`, fingerprint)
	if err != nil {
		return fmt.Errorf("remove from blocklist: %w", err)
	}
	return nil
}

func (s *SQLiteStore) GetBlocklist(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT fingerprint FROM blocklist ORDER BY fingerprint`)
	if err != nil {
		return nil, fmt.Errorf("get blocklist: %w", err)
	}
	defer func() {
		if err := rows.Close(); err != nil {
			slog.Error("close rows", "error", err)
		}
	}()

	result := make([]string, 0)
	for rows.Next() {
		var fp string
		if err := rows.Scan(&fp); err != nil {
			return nil, fmt.Errorf("scan fingerprint: %w", err)
		}
		result = append(result, fp)
	}
	return result, rows.Err()
}

// GetBlocklistForCA returns the revoked fingerprints scoped to a single CA — the
// set an agent under that CA needs to reject peers, without leaking other
// operators' revocations across the tenant boundary (#203). Rows with an empty
// ca_id (legacy/orphan entries from before the column was populated, whose
// owning host is already deleted so the CA can't be recovered) are included as a
// fail-safe so revocation is never silently weakened.
func (s *SQLiteStore) GetBlocklistForCA(ctx context.Context, caID string) ([]string, error) {
	return getBlocklistForCA(ctx, s.db, caID)
}

func getBlocklistForCA(ctx context.Context, db sqlConn, caID string) ([]string, error) {
	rows, err := db.QueryContext(ctx,
		`SELECT fingerprint FROM blocklist WHERE ca_id = ? OR ca_id = '' ORDER BY fingerprint`, caID)
	if err != nil {
		return nil, fmt.Errorf("get blocklist for ca: %w", err)
	}
	defer func() {
		if err := rows.Close(); err != nil {
			slog.Error("close rows", "error", err)
		}
	}()

	result := make([]string, 0)
	for rows.Next() {
		var fp string
		if err := rows.Scan(&fp); err != nil {
			return nil, fmt.Errorf("scan fingerprint: %w", err)
		}
		result = append(result, fp)
	}
	return result, rows.Err()
}

// --- Cert-expiry alert dedup ---

// RecordCertAlert upserts the (host_id, alerted_not_after) tuple so subsequent
// scans for the same cert do not re-emit the alert. Update alerted_at to now
// on every call so dashboards can show "last fired" times.
func (s *SQLiteStore) RecordCertAlert(ctx context.Context, hostID string, alertedNotAfter time.Time) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO cert_alerts (host_id, alerted_not_after, alerted_at) VALUES (?, ?, ?)
		 ON CONFLICT(host_id) DO UPDATE SET alerted_not_after = excluded.alerted_not_after, alerted_at = excluded.alerted_at`,
		hostID, alertedNotAfter, time.Now(),
	)
	if err != nil {
		return fmt.Errorf("record cert alert: %w", err)
	}
	return nil
}

// GetCertAlert returns the alerted_not_after recorded for hostID, or
// ErrNotFound when no alert has been recorded yet.
func (s *SQLiteStore) GetCertAlert(ctx context.Context, hostID string) (time.Time, error) {
	var t time.Time
	err := s.db.QueryRowContext(ctx, `SELECT alerted_not_after FROM cert_alerts WHERE host_id = ?`, hostID).Scan(&t)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, ErrNotFound
	}
	if err != nil {
		return time.Time{}, fmt.Errorf("get cert alert: %w", err)
	}
	return t, nil
}

// --- Server settings (key/value) ---

// GetServerSetting returns the stored value for key, or "" + ErrNotFound
// when the key has never been set.
func (s *SQLiteStore) GetServerSetting(ctx context.Context, key string) (string, error) {
	var value string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM server_settings WHERE key = ?`, key).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", fmt.Errorf("get server setting: %w", err)
	}
	return value, nil
}

// SetServerSetting upserts a key/value pair into server_settings.
func (s *SQLiteStore) SetServerSetting(ctx context.Context, key, value string) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO server_settings (key, value) VALUES (?, ?)
		 ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
		key, value,
	)
	if err != nil {
		return fmt.Errorf("set server setting: %w", err)
	}
	return nil
}

// --- Config Versioning ---

func (s *SQLiteStore) BumpNetworkConfigVersion(ctx context.Context, networkID string) error {
	result, err := s.db.ExecContext(ctx, `UPDATE networks SET config_version = config_version + 1
		WHERE id = ? AND NOT EXISTS (
			SELECT 1 FROM mesh_imports WHERE network_id = ? AND status = ?
		)`, networkID, networkID, models.MeshImportStatusCollecting)
	if err != nil {
		return fmt.Errorf("bump config version: %w", err)
	}
	if rows, err := result.RowsAffected(); err != nil {
		return fmt.Errorf("bump config version rows: %w", err)
	} else if rows == 0 {
		return meshImportNetworkMutationError(ctx, s.db, networkID)
	}
	return nil
}

func (s *SQLiteStore) GetNetworkConfigVersion(ctx context.Context, networkID string) (int, error) {
	var version int
	err := s.db.QueryRowContext(ctx, `SELECT config_version FROM networks WHERE id = ?`, networkID).Scan(&version)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, fmt.Errorf("get config version: %w", err)
	}
	return version, nil
}

// HostConfigDelivery is the control-plane snapshot, not an observation of the
// running Nebula process. Legacy agents can advance the host version without
// acknowledging it.
type HostConfigDelivery struct {
	SupportsAck    bool
	HostVersion    int
	NetworkVersion int
	PendingVersion int
}

func (s *SQLiteStore) GetHostConfigDelivery(ctx context.Context, hostID string) (HostConfigDelivery, error) {
	var d HostConfigDelivery
	err := s.db.QueryRowContext(ctx, `SELECT COALESCE(p.config_ack_v1, 0), h.config_version,
		n.config_version, COALESCE(p.pending_config_version, 0)
		FROM hosts h JOIN networks n ON n.id = h.network_id
		LEFT JOIN host_agent_profiles p ON p.host_id = h.id WHERE h.id = ?`, hostID).
		Scan(&d.SupportsAck, &d.HostVersion, &d.NetworkVersion, &d.PendingVersion)
	if errors.Is(err, sql.ErrNoRows) {
		return HostConfigDelivery{}, ErrNotFound
	}
	if err != nil {
		return HostConfigDelivery{}, fmt.Errorf("get host config delivery: %w", err)
	}
	return d, nil
}

func (s *SQLiteStore) GetHostConfigVersion(ctx context.Context, hostID string) (int, error) {
	var version int
	err := s.db.QueryRowContext(ctx, `SELECT config_version FROM hosts WHERE id = ?`, hostID).Scan(&version)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, fmt.Errorf("get host config version: %w", err)
	}
	return version, nil
}

func (s *SQLiteStore) UpdateHostConfigVersion(ctx context.Context, hostID string, version int) error {
	result, err := s.db.ExecContext(ctx,
		`UPDATE hosts SET config_version=?, updated_at=? WHERE id=?`,
		version, time.Now(), hostID,
	)
	if err != nil {
		return fmt.Errorf("update host config version: %w", err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("update host config version rows affected: %w", err)
	}
	if rows == 0 {
		return ErrNotFound
	}
	return nil
}

// --- Network Config ---

func (s *SQLiteStore) GetNetworkConfig(ctx context.Context, networkID, key string) (string, error) {
	var value string
	err := s.db.QueryRowContext(ctx,
		`SELECT value FROM network_config WHERE network_id = ? AND key = ?`, networkID, key,
	).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", fmt.Errorf("get network config: %w", err)
	}
	return value, nil
}

func (s *SQLiteStore) SetNetworkConfig(ctx context.Context, networkID, key, value string) error {
	result, err := s.db.ExecContext(ctx,
		`INSERT INTO network_config (network_id, key, value)
		 SELECT ?, ?, ?
		 WHERE NOT EXISTS (
			SELECT 1 FROM mesh_imports WHERE network_id = ? AND status = ?
		 )
		 ON CONFLICT(network_id, key) DO UPDATE SET value = excluded.value`,
		networkID, key, value, networkID, models.MeshImportStatusCollecting,
	)
	if err != nil {
		return fmt.Errorf("set network config: %w", err)
	}
	if rows, err := result.RowsAffected(); err != nil {
		return fmt.Errorf("set network config rows: %w", err)
	} else if rows == 0 {
		return ErrMeshImportInProgress
	}
	return nil
}

// SetNetworkConfigAndBumpVersion atomically sets a config value and bumps the config version.
func (s *SQLiteStore) SetNetworkConfigAndBumpVersion(ctx context.Context, networkID, key, value string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	defer func() {
		if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
			slog.Error("rollback", "error", err)
		}
	}()

	result, err := tx.ExecContext(ctx,
		`INSERT INTO network_config (network_id, key, value)
		 SELECT ?, ?, ?
		 WHERE NOT EXISTS (
			SELECT 1 FROM mesh_imports WHERE network_id = ? AND status = ?
		 )
		 ON CONFLICT(network_id, key) DO UPDATE SET value = excluded.value`,
		networkID, key, value, networkID, models.MeshImportStatusCollecting,
	)
	if err != nil {
		return fmt.Errorf("set network config: %w", err)
	}
	if rows, err := result.RowsAffected(); err != nil {
		return fmt.Errorf("set network config rows: %w", err)
	} else if rows == 0 {
		return ErrMeshImportInProgress
	}

	result, err = tx.ExecContext(ctx, `UPDATE networks SET config_version = config_version + 1
		WHERE id = ? AND NOT EXISTS (
			SELECT 1 FROM mesh_imports WHERE network_id = ? AND status = ?
		)`, networkID, networkID, models.MeshImportStatusCollecting)
	if err != nil {
		return fmt.Errorf("bump config version: %w", err)
	}
	if rows, err := result.RowsAffected(); err != nil {
		return fmt.Errorf("bump config version rows: %w", err)
	} else if rows == 0 {
		return meshImportNetworkMutationError(ctx, tx, networkID)
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit config and version: %w", err)
	}
	return nil
}

// --- Audit Log ---

func (s *SQLiteStore) AddAuditEntry(ctx context.Context, actor, action, resource, details string) error {
	return addAuditEntry(ctx, s.db, actor, action, resource, details)
}

func addAuditEntry(ctx context.Context, db sqlConn, actor, action, resource, details string) error {
	// The id must not be timestamp-derived: two concurrent writes landing
	// on the same nanosecond would collide on the PRIMARY KEY, and every
	// caller fire-and-forgets this method's error, so the losing row would
	// vanish silently. 16 random bytes make collisions cryptographically
	// negligible.
	suffix := make([]byte, 16)
	if _, err := rand.Read(suffix); err != nil {
		return fmt.Errorf("audit entry id: %w", err)
	}
	id := "audit_" + hex.EncodeToString(suffix)
	_, err := db.ExecContext(ctx,
		`INSERT INTO audit_log (id, actor, action, resource, details) VALUES (?, ?, ?, ?, ?)`,
		id, actor, action, resource, details,
	)
	if err != nil {
		return fmt.Errorf("add audit entry: %w", err)
	}
	return nil
}

func (s *SQLiteStore) ListAuditEntries(ctx context.Context, filter AuditFilter) ([]*models.AuditEntry, error) {
	query := `SELECT id, timestamp, actor, action, resource, COALESCE(details, '') FROM audit_log WHERE 1=1`
	var args []any

	if filter.Action != "" {
		query += ` AND action = ?`
		args = append(args, filter.Action)
	}
	query += ` ORDER BY timestamp DESC`

	limit := filter.Limit
	if limit <= 0 {
		limit = 100
	}
	query += ` LIMIT ?`
	args = append(args, limit)

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list audit entries: %w", err)
	}
	defer func() {
		if err := rows.Close(); err != nil {
			slog.Error("close rows", "error", err)
		}
	}()

	result := make([]*models.AuditEntry, 0)
	for rows.Next() {
		e := &models.AuditEntry{}
		if err := rows.Scan(&e.ID, &e.Timestamp, &e.Actor, &e.Action, &e.Resource, &e.Details); err != nil {
			return nil, fmt.Errorf("scan audit entry: %w", err)
		}
		result = append(result, e)
	}
	return result, rows.Err()
}
