package store

import (
	"context"
	"time"

	"github.com/forgekeep/nebula-mesh/internal/models"
)

// HostFilter specifies filters for listing hosts.
type HostFilter struct {
	NetworkID string
	Group     string
	Status    models.HostStatus
	// CAIDs scopes results to hosts under these CA ids. When non-empty the
	// scope is applied in SQL, so it composes correctly with Limit — the
	// limit applies after scoping, not before. Empty means no CA scoping.
	CAIDs []string
	Limit int // 0 = no limit
}

// AuditFilter specifies filters for audit log queries.
type AuditFilter struct {
	Action string
	Limit  int
}

type MeshImportFinalizeHost struct {
	SnapshotID string
	Host       models.Host
}

type MeshImportTrustedCertificates struct {
	Current        []string `json:"current"`
	OtherUnexpired []string `json:"other_unexpired"`
}

type MeshImportFinalizeInput struct {
	ID           string
	Revision     int64
	Hosts        []MeshImportFinalizeHost
	FirewallJSON string
	Blocklist    []string // Operator-supplied CA blocklist; nil is not an explicit empty list.
	Certificates MeshImportTrustedCertificates
	Now          time.Time
}

// Store defines the persistence interface for the management server.
type Store interface {
	// CAs
	CreateCA(ctx context.Context, c *models.CA) error
	GetCA(ctx context.Context, id string) (*models.CA, error)
	GetCAByFingerprint(ctx context.Context, fp string) (*models.CA, error)
	ListCAs(ctx context.Context) ([]*models.CA, error)
	ListCAsByOwner(ctx context.Context, ownerID string) ([]*models.CA, error)
	ListCAsApproachingExpiry(ctx context.Context, thresholdRatio float64) ([]*models.CA, error)
	FindCAByPredecessor(ctx context.Context, predecessorID string) (*models.CA, error)
	UpdateCAStatus(ctx context.Context, id string, status models.CAStatus) error
	DeleteCAForOperator(ctx context.Context, operatorID, caID string) error

	// Webhook subscriptions
	CreateWebhookSubscription(ctx context.Context, sub *models.WebhookSubscription) error
	GetWebhookSubscription(ctx context.Context, id string) (*models.WebhookSubscription, error)
	ListWebhookSubscriptions(ctx context.Context) ([]*models.WebhookSubscription, error)
	ListWebhookSubscriptionsByOwner(ctx context.Context, ownerID string) ([]*models.WebhookSubscription, error)
	ListActiveWebhookSubscriptionsForCA(ctx context.Context, caID string) ([]*models.WebhookSubscription, error)
	UpdateWebhookSubscription(ctx context.Context, sub *models.WebhookSubscription) error
	DeleteWebhookSubscription(ctx context.Context, id string) error
	RecordWebhookDelivery(ctx context.Context, id string, ok bool, errMsg string, at time.Time) error

	// Networks
	CreateNetwork(ctx context.Context, n *models.Network) error
	GetNetwork(ctx context.Context, id string) (*models.Network, error)
	ListNetworks(ctx context.Context) ([]*models.Network, error)
	UpdateNetwork(ctx context.Context, n *models.Network) error

	// Existing mesh adoption.
	CreateMeshImport(ctx context.Context, item *models.MeshImport, rawToken string) error
	GetMeshImport(ctx context.Context, id string) (*models.MeshImport, error)
	GetMeshImportByToken(ctx context.Context, rawToken string, now time.Time) (*models.MeshImport, error)
	ListMeshImports(ctx context.Context) ([]*models.MeshImport, error)
	ListMeshImportsByOwner(ctx context.Context, ownerID string) ([]*models.MeshImport, error)
	RotateMeshImportToken(ctx context.Context, id, rawToken string, expiresAt, now time.Time) error
	CancelMeshImport(ctx context.Context, id, reason string, now time.Time) error
	CreateMeshImportChallenge(ctx context.Context, challenge *models.MeshImportChallenge, now time.Time) error
	GetMeshImportChallenge(ctx context.Context, id string) (*models.MeshImportChallenge, error)
	RegisterImportedHost(ctx context.Context, registration *models.MeshImportRegistration, now time.Time) (*models.MeshImportRegistrationResult, error)
	ListMeshImportSnapshots(ctx context.Context, meshImportID string) ([]*models.MeshImportSnapshot, error)
	FinalizeMeshImport(ctx context.Context, input MeshImportFinalizeInput) error
	GetHostAgentProfile(ctx context.Context, hostID string) (*models.HostAgentProfile, error)
	SetPendingHostConfigVersion(ctx context.Context, hostID string, version int) error
	AcknowledgeHostConfigVersion(ctx context.Context, hostID string, version int) error
	GetMeshImportTombstone(ctx context.Context, fingerprint string) (*models.MeshImportTombstone, error)

	// Hosts
	CreateHost(ctx context.Context, h *models.Host) error
	GetHost(ctx context.Context, id string) (*models.Host, error)
	GetHostByFingerprint(ctx context.Context, fingerprint string) (*models.Host, error)
	GetHostByName(ctx context.Context, networkID, name string) (*models.Host, error)
	ListHosts(ctx context.Context, filter HostFilter) ([]*models.Host, error)
	// UpdateHost persists the host row and atomically resets its
	// config_version to 0 in the same transaction (SEC-PERSIST-001), so the
	// agent re-renders its config on the next poll.
	UpdateHost(ctx context.Context, h *models.Host) error
	UpdateHostLastSeen(ctx context.Context, id string, t time.Time) error
	ReportHostNebulaRuntime(ctx context.Context, id, version, os string, at time.Time) (bool, error)
	SetHostNebulaRestartPending(ctx context.Context, id string, pending bool, at time.Time) (bool, error)
	UpdateHostCert(ctx context.Context, id, fingerprint string, expiresAt time.Time) error
	UpdateHostStatus(ctx context.Context, id string, status models.HostStatus) error
	DeleteHost(ctx context.Context, id string) error
	GetHostForOperator(ctx context.Context, operatorID, hostID string) (*models.Host, error)
	BlockHostForOperator(ctx context.Context, operatorID, hostID, reason string) (*models.Host, error)
	// DeleteHostForOperator binds the delete and its certificate revocation to
	// an active-operator and CA-ownership check inside the same transaction
	// (SEC-TENANT-001), so an authorization that went stale before the
	// mutation cannot commit.
	DeleteHostForOperator(ctx context.Context, operatorID, hostID, reason string) (*models.Host, error)
	// UnblockHostForOperator binds reauthorizing a blocked host to an
	// active-operator and CA-ownership check inside the same transaction
	// (SEC-TENANT-001), so a stale authorization cannot commit.
	UnblockHostForOperator(ctx context.Context, operatorID, hostID string) (*models.Host, error)
	UnblockHost(ctx context.Context, id string) (*models.Host, error)
	DeleteHostAndBlockCert(ctx context.Context, id, reason string) error

	// Agent authorization (ADR 0004 / #75).
	//
	// SetPrevFingerprint records the prior cert fingerprint and the time of
	// rotation; SaveCertificateAndUpdateHostCert is the natural caller.
	// ClearPrevFingerprint drops the overlap window once the agent has
	// successfully polled under the new fingerprint.
	//
	// SetPendingRekey is a compare-and-swap that succeeds only when the host
	// is not already mid-rekey; the second concurrent call returns
	// ErrRekeyAlreadyPending so the API layer can answer 409.
	SetPrevFingerprint(ctx context.Context, hostID, prev string, rotatedAt time.Time) error
	ClearPrevFingerprint(ctx context.Context, hostID string) error
	SetPendingRekey(ctx context.Context, hostID string) error
	ClearPendingRekey(ctx context.Context, hostID string) error
	UpdateHostSigningPub(ctx context.Context, hostID, signingPubPEM string) error

	// AddPopNonce records a (hostID, nonce) pair valid until expiresAt.
	// Returns nil when the row was freshly inserted (or replaced an expired
	// duplicate); returns ErrReplayedNonce when a live duplicate exists.
	// Rows past expiresAt are pruned lazily on the next call; callers must
	// not infer freshness from the row's age alone. GHSA-v2jf-442r-6mjh.
	AddPopNonce(ctx context.Context, hostID, nonce string, expiresAt time.Time) error

	// Enrollment tokens
	CreateHostAndToken(ctx context.Context, h *models.Host, t *models.EnrollmentToken, rawToken string) error
	CreateToken(ctx context.Context, t *models.EnrollmentToken, rawToken string) error
	CreateTokenForHost(ctx context.Context, hostID, token string, expiresAt time.Time) error
	CreateRekeyTokenIfPending(ctx context.Context, host *models.Host, token string, expiresAt time.Time) (bool, error)
	CreateReenrollmentTokenForOperator(ctx context.Context, operatorID string, expected *models.Host, token string, expiresAt time.Time) error
	ConsumeToken(ctx context.Context, token string) (*models.EnrollmentToken, error)
	GetEnrollmentToken(ctx context.Context, token string) (*models.EnrollmentToken, error)

	// Certificates
	SaveCertificate(ctx context.Context, hostID string, certPEM []byte, fp string, notBefore, notAfter time.Time) error
	SaveCertificateAndEnrollHost(ctx context.Context, hostID string, certPEM []byte, fp string, notBefore, notAfter time.Time) error
	SaveCertificateIfIssuanceAllowed(ctx context.Context, expectedHost *models.Host, certPEM []byte, fp string, notBefore, notAfter time.Time, render func([]string) error) error
	ConsumeTokenAndEnrollHost(ctx context.Context, hostID, token string, certPEM []byte, fp string, notBefore, notAfter time.Time) error
	// ConsumeTokenAndEnrollHostWithProfile atomically binds an enrollment to a
	// signed certificate identity snapshot. If Name, NebulaIPs, or Groups changed after
	// signing, the transaction keeps pending_rekey set so a stale certificate is
	// never treated as satisfying the newer identity.
	ConsumeTokenAndEnrollHostWithProfile(ctx context.Context, hostID, token string, certPEM []byte, fp string, notBefore, notAfter time.Time, signingPubPEM string, profile models.AgentProfile, signedIdentity *models.CertificateIdentity) (int, error)
	SaveCertificateAndUpdateHostCert(ctx context.Context, hostID, signedFrom string, certPEM []byte, fp string, notBefore, notAfter time.Time, signedIdentity *models.CertificateIdentity) error
	GetCurrentCertificate(ctx context.Context, hostID string) ([]byte, error)
	GetCertificateInfo(ctx context.Context, hostID string) (*models.CertificateInfo, error)
	ListEnrolledHostCerts(ctx context.Context) ([]*models.CertificateInfo, error)

	// Blocklist
	AddToBlocklist(ctx context.Context, fingerprint, hostID, reason string) error
	RemoveFromBlocklist(ctx context.Context, fingerprint string) error
	GetBlocklist(ctx context.Context) ([]string, error)
	GetBlocklistForCA(ctx context.Context, caID string) ([]string, error)

	// Config versioning
	BumpNetworkConfigVersion(ctx context.Context, networkID string) error
	GetNetworkConfigVersion(ctx context.Context, networkID string) (int, error)
	GetHostConfigDelivery(ctx context.Context, hostID string) (HostConfigDelivery, error)
	GetHostConfigVersion(ctx context.Context, hostID string) (int, error)
	UpdateHostConfigVersion(ctx context.Context, hostID string, version int) error

	// Network config (key-value)
	GetNetworkConfig(ctx context.Context, networkID, key string) (string, error)
	SetNetworkConfig(ctx context.Context, networkID, key, value string) error
	SetNetworkConfigAndBumpVersion(ctx context.Context, networkID, key, value string) error

	// Audit log
	AddAuditEntry(ctx context.Context, actor, action, resource, details string) error
	ListAuditEntries(ctx context.Context, filter AuditFilter) ([]*models.AuditEntry, error)

	// Cert-expiry alert dedup state. RecordCertAlert remembers that an
	// alert was emitted for the given host whose current cert expires at
	// alertedNotAfter; GetCertAlert returns the previously alerted
	// not_after, or ErrNotFound if no alert has been recorded yet.
	RecordCertAlert(ctx context.Context, hostID string, alertedNotAfter time.Time) error
	GetCertAlert(ctx context.Context, hostID string) (time.Time, error)

	// Server-wide key/value settings (e.g. enforce_2fa). Empty string is
	// returned when the key has never been set — callers convert to typed
	// defaults via the helpers in the consuming package.
	GetServerSetting(ctx context.Context, key string) (string, error)
	SetServerSetting(ctx context.Context, key, value string) error

	// Operators
	CreateOperator(ctx context.Context, op *models.Operator) error
	// SeedInitialAdminOperator atomically inserts op (and optionally key,
	// when key is non-nil) only if the operators table is empty. Returns
	// (true, nil) when this call performed the seed, (false, nil) when
	// another caller already populated the table. The check + insert run
	// in a single transaction, so concurrent boots cannot both seed.
	SeedInitialAdminOperator(ctx context.Context, op *models.Operator, key *models.OperatorAPIKey, rawKey string) (bool, error)
	GetOperator(ctx context.Context, id string) (*models.Operator, error)
	GetOperatorByUsername(ctx context.Context, username string) (*models.Operator, error)
	GetOperatorByOIDC(ctx context.Context, issuer, subject string) (*models.Operator, error)
	ListOperators(ctx context.Context) ([]*models.Operator, error)
	UpdateOperatorPassword(ctx context.Context, id, passwordHash string) error
	UpdateOperatorLastLogin(ctx context.Context, id string, t time.Time) error
	RecordFailedLoginAttempt(ctx context.Context, id string, maxAttempts int, lockUntil time.Time) (bool, error)
	ResetFailedLoginAttempts(ctx context.Context, id string) error
	DisableOperator(ctx context.Context, id string) error
	RevokeOIDCOperator(ctx context.Context, issuer, subject string, event *OIDCOffboardingEvent) error
	EnableOperator(ctx context.Context, id string) error

	// Operator TOTP / recovery codes
	ReserveOperatorSecondFactorAttempt(ctx context.Context, id string, now time.Time, window time.Duration, limit int) (bool, error)
	SetOperatorTOTP(ctx context.Context, id, secret string, enabled bool) error
	// ConsumeOperatorTOTPTimestep atomically records the TOTP timestep a
	// code was accepted at, rejecting (ErrTOTPReplayed) any timestep at or
	// below the last accepted one so an observed code cannot be replayed
	// within its validity window (RFC 6238 §5.2).
	ConsumeOperatorTOTPTimestep(ctx context.Context, id string, ts int64) error
	ReplaceOperatorRecoveryCodes(ctx context.Context, id string, rawCodes []string) error
	ConsumeOperatorRecoveryCode(ctx context.Context, id, rawCode string) error
	ListOperatorRecoveryCodes(ctx context.Context, id string) ([]string, error)
	ResetOperatorTOTPBreakGlass(ctx context.Context, username string) error

	// Operator API keys
	CreateOperatorAPIKey(ctx context.Context, k *models.OperatorAPIKey, rawKey string) error
	GetOperatorAPIKey(ctx context.Context, keyID string) (*models.OperatorAPIKey, error)
	GetOperatorByAPIKey(ctx context.Context, rawKey string) (*models.Operator, *models.OperatorAPIKey, error)
	ListOperatorAPIKeys(ctx context.Context, operatorID string) ([]*models.OperatorAPIKey, error)
	RevokeOperatorAPIKey(ctx context.Context, keyID string) error
	TouchOperatorAPIKey(ctx context.Context, keyID string, t time.Time) error

	// Operator sessions
	ConsumeOIDCLoginState(ctx context.Context, digest [32]byte, expiresAt int64) error
	CreateOperatorSession(ctx context.Context, s *models.OperatorSession) error
	GetOperatorBySession(ctx context.Context, token string) (*models.Operator, error)
	GetPendingTwoFactorOperator(ctx context.Context, token string) (*models.Operator, error)
	PromoteOperatorSession(ctx context.Context, token, newToken string, newExpiry time.Time) error
	DeleteOperatorSession(ctx context.Context, token string) error
	DeleteOperatorSessionsByOperator(ctx context.Context, operatorID string) error
	DeleteOperatorSessionsByOperatorExcept(ctx context.Context, operatorID, keepToken string) error
	DeleteExpiredOperatorSessions(ctx context.Context, before time.Time) error

	// Lifecycle
	Migrate(ctx context.Context) error
	Ping(ctx context.Context) error
	Close() error
}
