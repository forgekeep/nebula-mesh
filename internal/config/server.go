package config

import (
	"bytes"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/forgekeep/nebula-mesh/internal/fsutil"
	"github.com/forgekeep/nebula-mesh/internal/models"
)

// CAAutoRotateConfig configures the CA auto-rotation scanner: interval between scans,
// and threshold (as fraction of total lifetime) to trigger rotation.
// Defaults: Interval=6h, Threshold=0.20 (applied at runtime in the scanner).
type CAAutoRotateConfig struct {
	Enabled   bool          `yaml:"enabled,omitempty"`
	Interval  time.Duration `yaml:"interval,omitempty"`
	Threshold float64       `yaml:"threshold,omitempty"`
}

// CAImportConfig bounds server-side Argon2 work for encrypted CA keys.
// Zero values use the conservative defaults from internal/caimport.
type CAImportConfig struct {
	MaxArgon2MemoryKiB   uint32 `yaml:"max_argon2_memory_kib,omitempty"`
	MaxArgon2Iterations  uint32 `yaml:"max_argon2_iterations,omitempty"`
	MaxArgon2Parallelism uint8  `yaml:"max_argon2_parallelism,omitempty"`
}

type ServerConfig struct {
	Listen     string      `yaml:"listen"`
	DataDir    string      `yaml:"data_dir"`
	DBPath     string      `yaml:"db_path"`
	UIPassword string      `yaml:"ui_password,omitempty"`
	LogLevel   string      `yaml:"log_level"`
	TLSCert    string      `yaml:"tls_cert,omitempty"`
	TLSKey     string      `yaml:"tls_key,omitempty"`
	OIDC       *OIDCConfig `yaml:"oidc,omitempty"`

	// AllowInsecureHTTP opts out of the plaintext-HTTP guard (#179). Without
	// TLS, the server only binds a loopback address (safe behind a local
	// reverse proxy); binding a routable address in cleartext is refused
	// unless this is set true (or the --insecure-http flag is passed). Keep
	// it false in production — credentials would otherwise transit in the clear.
	AllowInsecureHTTP bool `yaml:"allow_insecure_http,omitempty"`

	// TrustedSecretIngressProxy allows a local TLS-terminating proxy to mark
	// private-key import requests with X-Forwarded-Proto: https. The request
	// policy additionally requires a loopback listener and peer and a public
	// Host value. The proxy must overwrite, not append, the header.
	TrustedSecretIngressProxy bool `yaml:"trusted_secret_ingress_proxy,omitempty"`

	// CAImport sets resource caps for encrypted CA private-key import.
	CAImport CAImportConfig `yaml:"ca_import,omitempty"`

	// MasterKey is a base64-encoded 32-byte AES-256 key used to wrap
	// per-CA DEKs in the cas table. May be supplied via the
	// NEBULA_MGMT_MASTER_KEY env var instead.
	MasterKey string `yaml:"master_key,omitempty"`

	// AllowSelfRegistration controls whether unauthenticated visitors can
	// create their own operator account through /ui/register. Defaults to
	// false so closed deployments stay closed by default; administrators
	// can still create operators manually via the existing
	// `nebula-mgmt user create` CLI or `POST /api/v1/operators` API.
	AllowSelfRegistration bool `yaml:"allow_self_registration,omitempty"`

	// Metrics configures the optional /metrics Prometheus exporter. Default
	// is "enabled" so out-of-the-box installs can be scraped immediately;
	// air-gapped deployments can set Prometheus=false to drop the route.
	Metrics MetricsConfig `yaml:"metrics,omitempty"`

	// Alerts configures the cert-expiry alerter (see issue #41). Disabled
	// by default — operators must opt in by setting Enabled=true.
	Alerts AlertsConfig `yaml:"alerts,omitempty"`

	// Webhooks configures outbound lifecycle-event delivery (#256). Disabled
	// by default — operators opt in by setting Enabled=true and a URL.
	Webhooks WebhooksConfig `yaml:"webhooks,omitempty"`

	// RateLimit configures the per-IP, per-route-group token-bucket
	// limiter that fronts the Web UI and API (see issue #52). Enabled
	// by default so login + enrolment endpoints are protected from
	// online brute-force out of the box.
	RateLimit RateLimitConfig `yaml:"rate_limit,omitempty"`

	// Password configures the password policy applied to every server-
	// side password-setting path (see issue #48). All knobs are
	// optional: unset values fall back to the production defaults
	// (10-char min, 3-of-4 classes, common-pw + username block on).
	Password PasswordConfig `yaml:"password,omitempty"`

	// EnforceTOTP toggles admin-enforced 2FA (issue #49). When set, the
	// value is written into the server_settings table on startup so it
	// stays in effect across restarts. A nil pointer (unset YAML) leaves
	// the DB value alone — the future Settings UI (#47) will edit the
	// same row at runtime.
	EnforceTOTP *bool `yaml:"enforce_2fa,omitempty"`

	// EnrollmentTokenTTL is the default lifetime applied to freshly minted
	// enrollment tokens (ADR 0004 / #75). Per-network overrides live in
	// the `network_config` table under the `enrollment_token_ttl` key.
	// Empty / unparseable value falls back to 24h.
	EnrollmentTokenTTL string `yaml:"enrollment_token_ttl,omitempty"`

	// CAAutoRotate configures the periodic CA auto-rotation scanner (issue #110).
	// Disabled by default — operators must opt in by setting Enabled=true.
	CAAutoRotate CAAutoRotateConfig `yaml:"ca_auto_rotate,omitempty"`

	// CookieSecure controls the `Secure` attribute on session and OIDC
	// state cookies (GHSA-rqfj-vv8r-xhqc). When unset, the effective
	// value is inferred from the TLS configuration: true if both
	// tls_cert and tls_key are populated, false otherwise. Operators
	// terminating TLS at a reverse proxy must set this to true
	// explicitly — `rate_limit.trust_proxy_header` is not a reliable
	// signal that the proxy speaks TLS to clients.
	CookieSecure *bool `yaml:"cookie_secure,omitempty"`

	// legacyAPIKey tracks whether `api_key:` was detected in the YAML during load.
	// The field was deprecated in favor of one-time stdout output from `init` and
	// recovery via `nebula-mgmt ops mint-admin-key`.
	legacyAPIKey bool
}

// RequireSecureBind enforces the plaintext-HTTP guard (#179). It returns an
// error when the server would serve cleartext on a routable address:
//
//   - TLS configured (tls_cert+tls_key)            → always allowed.
//   - No TLS, AllowInsecureHTTP set                → allowed (explicit opt-out).
//   - No TLS, Listen bound to a loopback address   → allowed (proxy-friendly).
//   - No TLS, Listen bound to anything else        → refused.
//
// Called at startup after the --insecure-http flag has been folded into
// AllowInsecureHTTP, so the CLI flag and the config field share one code path.
func (c *ServerConfig) RequireSecureBind() error {
	if c.TLSCert != "" && c.TLSKey != "" {
		return nil
	}
	if c.AllowInsecureHTTP {
		return nil
	}
	if listenIsLoopback(c.Listen) {
		return nil
	}
	return fmt.Errorf("refusing to serve plaintext HTTP on non-loopback address %q: set tls_cert+tls_key, bind a loopback address behind a TLS-terminating proxy, or explicitly opt out with allow_insecure_http: true (or --insecure-http)", c.Listen)
}

// listenIsLoopback reports whether the host portion of a "host:port" listen
// address is a loopback address. An empty host ("" from ":8080") and the
// unspecified addresses (0.0.0.0 / ::) bind every interface and are NOT
// loopback. Unparseable hostnames (other than "localhost") are treated as
// non-loopback so the guard fails safe.
func listenIsLoopback(listen string) bool {
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		host = listen // no port present; classify the whole string
	}
	if host == "" {
		return false
	}
	if host == "localhost" {
		return true
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return addr.IsLoopback()
}

// hostIsPrivate reports whether host is a loopback, private, link-local, or
// unspecified address — i.e. not a routable public host. The link-local case
// covers the cloud-metadata endpoint (169.254.169.254). Hostnames that don't
// parse as an IP are treated as public (DNS is intentionally not resolved at
// config-load time), except the literal "localhost".
func hostIsPrivate(host string) bool {
	if host == "localhost" {
		return true
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	// Unmap an IPv4-mapped IPv6 form so the predicates classify it by its
	// embedded v4 address (covers ::ffff:0.0.0.0, which netip otherwise
	// reads as non-unspecified while 0.0.0.0 routes to localhost).
	addr = addr.Unmap()
	return addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsUnspecified()
}

// ValidateWebhookURL guards a webhook URL against SSRF (#188): the URL must be
// http/https with a host, and (unless allowPrivate) must not target a
// private/loopback/link-local address. field names the offending config key in
// errors so both alerts.webhook_url and webhooks.url can reuse it. DNS names are
// not resolved here — this is the config-load layer; the delivery-time layer
// (post-resolution dialer guard + per-redirect-hop re-check) lives in the
// alerts WebhookSink and the webhook.Dispatcher.
func ValidateWebhookURL(field, rawURL string, allowPrivate bool) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("%s: %w", field, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("%s: scheme must be http or https, got %q", field, u.Scheme)
	}
	if u.Hostname() == "" {
		return fmt.Errorf("%s: missing host", field)
	}
	if !allowPrivate && hostIsPrivate(u.Hostname()) {
		return fmt.Errorf("%s: %q is a private/loopback/link-local address; allow it explicitly only for an intentional internal sink", field, u.Hostname())
	}
	return nil
}

// CookieSecureResolved returns the effective Secure-cookie flag for this
// configuration. Explicit value wins; if unset, infer from the presence
// of TLS material on the server itself.
func (c ServerConfig) CookieSecureResolved() bool {
	if c.CookieSecure != nil {
		return *c.CookieSecure
	}
	return c.TLSCert != "" && c.TLSKey != ""
}

// HasLegacyAPIKey reports whether the YAML config contained a top-level
// `api_key:` key. The field was removed per #127 in favor of one-time
// stdout output and recovery via `nebula-mgmt ops mint-admin-key`.
func (c *ServerConfig) HasLegacyAPIKey() bool {
	return c.legacyAPIKey
}

// EnrollmentTokenTTLDuration returns the configured default token TTL parsed
// as a Go duration. Falls back to 24h when unset or invalid so the server
// always has a sane default.
func (c ServerConfig) EnrollmentTokenTTLDuration() time.Duration {
	if c.EnrollmentTokenTTL == "" {
		return 24 * time.Hour
	}
	d, err := time.ParseDuration(c.EnrollmentTokenTTL)
	if err != nil || d <= 0 {
		return 24 * time.Hour
	}
	return d
}

// PasswordConfig overrides the password policy defaults.
type PasswordConfig struct {
	MinLength      *int  `yaml:"min_length,omitempty"`
	RequireClasses *int  `yaml:"require_classes,omitempty"`
	BlockCommon    *bool `yaml:"block_common,omitempty"`
	BlockUsername  *bool `yaml:"block_username,omitempty"`
}

// RateLimitConfig drives the rate-limit middleware. Enabled defaults to
// true; turn it off in trusted-network deployments by setting
// `rate_limit: { enabled: false }`. Set `trust_proxy_header: true` when
// running behind a reverse proxy that adds X-Forwarded-For. A direct loopback
// peer is trusted automatically; list other trusted hops in `trusted_proxies`.
type RateLimitConfig struct {
	// Enabled is a pointer so an absent YAML block defaults to "true"
	// (issue #52 requires on-by-default) while still allowing a
	// `rate_limit: { enabled: false }` to disable it.
	Enabled          *bool                           `yaml:"enabled,omitempty"`
	TrustProxyHeader bool                            `yaml:"trust_proxy_header,omitempty"`
	TrustedProxies   []string                        `yaml:"trusted_proxies,omitempty"`
	Groups           map[string]RateLimitGroupConfig `yaml:"groups,omitempty"`
}

// RateLimitGroupConfig is the per-group rate/burst pair.
type RateLimitGroupConfig struct {
	Rate  float64 `yaml:"rate"`
	Burst int     `yaml:"burst"`
}

// IsEnabled returns whether the limiter should run. Default: true.
func (c RateLimitConfig) IsEnabled() bool {
	if c.Enabled == nil {
		return true
	}
	return *c.Enabled
}

// TrustedProxyPrefixes parses the configured proxy CIDRs. Loopback peers are
// trusted implicitly when TrustProxyHeader is enabled.
func (c RateLimitConfig) TrustedProxyPrefixes() ([]netip.Prefix, error) {
	prefixes := make([]netip.Prefix, 0, len(c.TrustedProxies))
	for _, raw := range c.TrustedProxies {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil {
			return nil, fmt.Errorf("rate_limit.trusted_proxies entry %q: %w", raw, err)
		}
		prefixes = append(prefixes, prefix.Masked())
	}
	return prefixes, nil
}

// AlertsConfig drives the periodic cert-expiry scanner and its sinks.
// Threshold and Interval are parsed as Go durations (e.g. "72h", "5m").
type AlertsConfig struct {
	Enabled           bool   `yaml:"enabled,omitempty"`
	Interval          string `yaml:"interval,omitempty"`
	Threshold         string `yaml:"threshold,omitempty"`
	WebhookURL        string `yaml:"webhook_url,omitempty"`
	WebhookHMACSecret string `yaml:"webhook_hmac_secret,omitempty"`

	// AllowPrivateWebhook permits webhook_url to point at a loopback/private/
	// link-local address. Default false rejects such targets at startup as an
	// SSRF guard (#188); set true for an intentional internal sink (e.g. a
	// co-located Alertmanager).
	AllowPrivateWebhook bool `yaml:"allow_private_webhook,omitempty"`
}

// WebhooksConfig configures the outbound lifecycle-event webhook (#256). The
// dispatcher signs each delivery (HMACSecret), filters by event type (Events;
// empty means all), and SSRF-guards the target unless AllowPrivate is set.
type WebhooksConfig struct {
	Enabled      bool     `yaml:"enabled,omitempty"`
	URL          string   `yaml:"url,omitempty"`
	HMACSecret   string   `yaml:"hmac_secret,omitempty"`
	AllowPrivate bool     `yaml:"allow_private,omitempty"`
	Events       []string `yaml:"events,omitempty"`
}

// IntervalDuration returns Interval as a time.Duration. Falls back to 5m
// when unset or unparseable, matching the documented default.
func (a AlertsConfig) IntervalDuration() time.Duration {
	if a.Interval == "" {
		return 5 * time.Minute
	}
	d, err := time.ParseDuration(a.Interval)
	if err != nil || d <= 0 {
		return 5 * time.Minute
	}
	return d
}

// ThresholdDuration returns Threshold as a time.Duration. Falls back to 72h
// (three days) when unset or unparseable, matching the documented default.
func (a AlertsConfig) ThresholdDuration() time.Duration {
	if a.Threshold == "" {
		return 72 * time.Hour
	}
	d, err := time.ParseDuration(a.Threshold)
	if err != nil || d <= 0 {
		return 72 * time.Hour
	}
	return d
}

// MetricsConfig toggles the Prometheus exporter and whether it requires auth.
type MetricsConfig struct {
	// Prometheus is a pointer so an unset value (yaml omitted) is treated
	// as the default (true). A user setting `prometheus: false` cleanly
	// disables the exporter.
	Prometheus *bool `yaml:"prometheus,omitempty"`

	// RequireAuth gates the /metrics endpoint behind the same bearer auth as
	// the API (#187). It is a pointer so an unset value (yaml omitted) takes
	// the default (true, #262): the metric labels expose host/network/CA IDs
	// and operational counters, so unauthenticated scraping is opt-in. Set
	// `require_auth: false` to allow it on a trusted network.
	RequireAuth *bool `yaml:"require_auth,omitempty"`
}

// PrometheusEnabled returns whether the Prometheus exporter should be served.
// Defaults to true when unset.
func (m MetricsConfig) PrometheusEnabled() bool {
	if m.Prometheus == nil {
		return true
	}
	return *m.Prometheus
}

// RequireAuthEnabled returns whether /metrics must be bearer-authenticated.
// Defaults to true when unset (#262); set `require_auth: false` to opt into
// unauthenticated scraping on a trusted network.
func (m MetricsConfig) RequireAuthEnabled() bool {
	if m.RequireAuth == nil {
		return true
	}
	return *m.RequireAuth
}

// OIDCConfig configures an OpenID Connect identity provider for operator
// login. If nil or Enabled=false, OIDC login is not offered.
type OIDCConfig struct {
	Enabled       bool     `yaml:"enabled"`
	Issuer        string   `yaml:"issuer"`
	ClientID      string   `yaml:"client_id"`
	ClientSecret  string   `yaml:"client_secret"`
	RedirectURL   string   `yaml:"redirect_url"`
	Scopes        []string `yaml:"scopes,omitempty"`
	UsernameClaim string   `yaml:"username_claim,omitempty"` // default "preferred_username"
	NameClaim     string   `yaml:"name_claim,omitempty"`     // default "name"
	GroupsClaim   string   `yaml:"groups_claim,omitempty"`   // default "groups"
	AllowedGroups []string `yaml:"allowed_groups,omitempty"`
	AllowedEmails []string `yaml:"allowed_emails,omitempty"`
	DefaultRole   string   `yaml:"default_role,omitempty"`

	// RequireEmailVerified gates the post-callback email_verified claim
	// check. Pointer-bool to distinguish unset (default true: the IdP
	// must assert email_verified before the address counts toward
	// AllowedEmails) from an explicit `false` opt-out. The explicit
	// opt-out is the escape hatch for legacy IdPs that omit the claim
	// or send it in a shape HandleCallback can't decode (numeric,
	// nested object, etc). emailVerifiedRequired() resolves nil → true.
	RequireEmailVerified *bool `yaml:"require_email_verified,omitempty"`

	// TLSCACert optionally pins the IdP's TLS trust to a PEM CA bundle at this
	// path (#264). When set, OIDC discovery, JWKS fetch, and token exchange use
	// a dedicated HTTP client whose RootCAs is this bundle, so a CA compromise
	// in the system trust store cannot MITM the IdP. Empty = use the system
	// trust store (default). The system store is untouched for every other
	// connection.
	TLSCACert string `yaml:"tls_ca_cert,omitempty"`
}

// EmailVerifiedRequired reports whether HandleCallback must enforce the
// email_verified claim. Defaults to true when RequireEmailVerified is
// unset.
func (o *OIDCConfig) EmailVerifiedRequired() bool {
	if o == nil || o.RequireEmailVerified == nil {
		return true
	}
	return *o.RequireEmailVerified
}

// Validate refuses configurations that would silently auto-provision the
// first OIDC user as admin. Either constrain who can log in (allowed_groups
// or allowed_emails), or auto-provision as a lower-privileged role
// (default_role != "admin"). Setting default_role: admin with empty
// allowlists is permitted only as a deliberate two-field opt-in to
// "anyone-who-can-log-in-is-admin".
func (o *OIDCConfig) Validate() error {
	if o == nil || !o.Enabled {
		return nil
	}
	// The issuer's discovery doc + JWKS are fetched over this URL at startup
	// (#188). Require https for a non-loopback issuer so the fetch can't be
	// downgraded or aimed at an internal http service; loopback issuers (local
	// dev IdPs like dex) may use http.
	if o.Issuer != "" {
		iss, err := url.Parse(o.Issuer)
		if err != nil {
			return fmt.Errorf("oidc.issuer: %w", err)
		}
		if iss.Scheme != "https" && !hostIsPrivate(iss.Hostname()) {
			return fmt.Errorf("oidc.issuer must use https for a non-loopback host (got %q)", o.Issuer)
		}
	}
	// A non-empty default_role must be a role CreateOperator accepts.
	// Otherwise the misconfiguration is silent until the first OIDC login,
	// where provisioning fails the store's allowlist and the operator gets
	// a 500 with no account created — fail loudly at startup instead.
	if o.DefaultRole != "" && !models.ValidOperatorRole(o.DefaultRole) {
		return fmt.Errorf("oidc.default_role %q is not a valid role; use %q or %q",
			o.DefaultRole, models.OperatorRoleAdmin, models.OperatorRoleUser)
	}
	roleUnsetOrAdmin := o.DefaultRole == "" || o.DefaultRole == "admin"
	noAllowlist := len(o.AllowedGroups) == 0 && len(o.AllowedEmails) == 0
	if roleUnsetOrAdmin && noAllowlist {
		return fmt.Errorf(
			"oidc.default_role %q with no oidc.allowed_groups or oidc.allowed_emails would silently grant admin to any successful login; set oidc.default_role to a non-admin role (e.g. %q), or set at least one allowlist entry",
			o.DefaultRole, "user",
		)
	}
	return nil
}

// detectLegacyAPIKey reports whether the YAML bytes contain a top-level
// `api_key:` key (uncommented, no leading whitespace). Used during load
// to emit a deprecation warning — the field was removed per #127.
func detectLegacyAPIKey(b []byte) bool {
	for _, line := range bytes.Split(b, []byte("\n")) {
		// Strip everything after `#` (comment).
		if i := bytes.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		// Trim trailing whitespace; keep leading whitespace as-is
		// for the "top-level only" check.
		line = bytes.TrimRight(line, " \t\r")
		// Top-level YAML key — no leading whitespace.
		if bytes.HasPrefix(line, []byte("api_key:")) {
			return true
		}
	}
	return false
}

func LoadServerConfig(path string) (*ServerConfig, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- operator-controlled config path is the documented API contract
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}

	cfg := &ServerConfig{
		Listen:   ":8080",
		DataDir:  "/var/lib/nebula-mgmt",
		DBPath:   "/var/lib/nebula-mgmt/nebula.db",
		LogLevel: "info",
	}

	// Detect if YAML contains legacy `api_key:` field for deprecation warning.
	cfg.legacyAPIKey = detectLegacyAPIKey(data)

	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}

	switch cfg.LogLevel {
	case "debug", "info", "warn", "error":
		// valid
	default:
		return nil, fmt.Errorf("invalid log_level: %q (must be debug, info, warn, or error)", cfg.LogLevel)
	}

	if (cfg.TLSCert == "") != (cfg.TLSKey == "") {
		return nil, fmt.Errorf("tls_cert and tls_key must both be set or both empty")
	}
	if cfg.TrustedSecretIngressProxy && !listenIsLoopback(cfg.Listen) {
		return nil, fmt.Errorf("trusted_secret_ingress_proxy requires a loopback listen address, got %q", cfg.Listen)
	}
	if _, err := cfg.RateLimit.TrustedProxyPrefixes(); err != nil {
		return nil, err
	}

	if err := cfg.OIDC.Validate(); err != nil {
		return nil, err
	}

	if cfg.Alerts.Enabled && cfg.Alerts.WebhookURL != "" {
		if err := ValidateWebhookURL("alerts.webhook_url", cfg.Alerts.WebhookURL, cfg.Alerts.AllowPrivateWebhook); err != nil {
			return nil, err
		}
	}

	if cfg.Webhooks.Enabled && cfg.Webhooks.URL != "" {
		if err := ValidateWebhookURL("webhooks.url", cfg.Webhooks.URL, cfg.Webhooks.AllowPrivate); err != nil {
			return nil, err
		}
	}

	if cfg.CAAutoRotate.Enabled {
		// Threshold: if non-zero, must be in (0, 1.0). Zero is OK (will apply default 0.20 at runtime).
		if cfg.CAAutoRotate.Threshold != 0 && (cfg.CAAutoRotate.Threshold <= 0 || cfg.CAAutoRotate.Threshold >= 1.0) {
			return nil, fmt.Errorf("ca_auto_rotate.threshold must be in range (0, 1.0), got %v", cfg.CAAutoRotate.Threshold)
		}
		// Interval: if non-zero, must be >= 1m. Zero is OK (will apply default 6h at runtime).
		if cfg.CAAutoRotate.Interval != 0 && cfg.CAAutoRotate.Interval < 1*time.Minute {
			return nil, fmt.Errorf("ca_auto_rotate.interval must be >= 1m, got %v", cfg.CAAutoRotate.Interval)
		}
	}

	return cfg, nil
}

// SaveServerConfig writes the config to path atomically (temp file + rename).
// Existing comments and unknown fields in the file are not preserved.
func SaveServerConfig(path string, cfg *ServerConfig) error {
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("create config dir: %w", err)
	}
	// 0o600: server.yml may hold sensitive operational settings; owner-only.
	if err := fsutil.AtomicWriteFile(path, data, 0o600); err != nil {
		return fmt.Errorf("write config: %w", err)
	}
	return nil
}
