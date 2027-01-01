package models

import (
	"errors"
	"net"
	"strconv"
	"strings"
	"time"
)

type HostStatus string

const (
	HostStatusPending   HostStatus = "pending"
	HostStatusEnrolled  HostStatus = "enrolled"
	HostStatusBlocked   HostStatus = "blocked"
	HostStatusImporting HostStatus = "importing"
)

type HostRole string

const (
	HostRoleHost            HostRole = "host"
	HostRoleLighthouse      HostRole = "lighthouse"
	HostRoleRelay           HostRole = "relay"
	HostRoleLighthouseRelay HostRole = "lighthouse+relay"
)

// ValidRole reports whether r is a known host role or empty (meaning "use default").
func ValidRole(r HostRole) bool {
	switch r {
	case "", HostRoleHost, HostRoleLighthouse, HostRoleRelay, HostRoleLighthouseRelay:
		return true
	default:
		return false
	}
}

// Lighthouse reports whether the role includes lighthouse duty.
func (r HostRole) Lighthouse() bool {
	return r == HostRoleLighthouse || r == HostRoleLighthouseRelay
}

// Relay reports whether the role includes relay duty.
func (r HostRole) Relay() bool {
	return r == HostRoleRelay || r == HostRoleLighthouseRelay
}

type HostKind string

const (
	HostKindAgent  HostKind = "agent"
	HostKindMobile HostKind = "mobile"
)

// ValidKind reports whether k is a known host kind.
func ValidKind(k HostKind) bool {
	switch k {
	case HostKindAgent, HostKindMobile:
		return true
	default:
		return false
	}
}

type HostVariant string

const (
	HostVariantNone    HostVariant = ""
	HostVariantIOS     HostVariant = "ios"
	HostVariantAndroid HostVariant = "android"
)

// ValidVariant reports whether v is a known host variant (including empty).
func ValidVariant(v HostVariant) bool {
	switch v {
	case HostVariantNone, HostVariantIOS, HostVariantAndroid:
		return true
	default:
		return false
	}
}

// ErrMobileRoleRestricted is returned when a mobile host is assigned a role
// other than host (e.g., lighthouse or relay). Mobile Nebula clients cannot
// reliably listen on a public socket in the background, so these roles are
// not supported for mobile hosts.
var ErrMobileRoleRestricted = errors.New("mobile hosts must have role=host (lighthouse/relay not supported)")

// ErrMobileVariantRequired is returned when a mobile host is created without
// specifying a variant (ios or android). The variant field is required to
// distinguish mobile client types.
var ErrMobileVariantRequired = errors.New("mobile hosts must have variant set to ios or android")

// ValidateMobileConstraints enforces role and variant constraints for mobile hosts.
// For kind=mobile, role must be host (or empty) and variant must be ios or android.
// For kind=agent, no constraints are applied (returns nil).
func ValidateMobileConstraints(kind HostKind, variant HostVariant, role HostRole) error {
	if kind != HostKindMobile {
		return nil
	}

	if role != "" && role != HostRoleHost {
		return ErrMobileRoleRestricted
	}

	if variant == HostVariantNone {
		return ErrMobileVariantRequired
	}

	return nil
}

// ErrRoleRequiresPublicIP is returned when a host with role=lighthouse or
// role=relay is created without a non-empty public_ip. Such a host would
// never be advertised to peers (see internal/api/enroll.go where
// static_host_map / lighthouse.hosts only include hosts whose PublicIP is
// set), so accept-and-silently-drop is replaced with reject-at-create.
var ErrRoleRequiresPublicIP = errors.New("public_ip is required when role is lighthouse or relay")

// ErrRoleRequiresListenPort is the listen_port counterpart of
// ErrRoleRequiresPublicIP: peers compose static_host_map entries as
// "public_ip:listen_port", so a zero port produces the same silent failure.
var ErrRoleRequiresListenPort = errors.New("listen_port is required when role is lighthouse or relay")

// ErrExtraEndpointsRequireLighthouse rejects advanced.extra_endpoints on a
// host peers never dial by static address, including a lighthouse being
// demoted while the list is still set.
var ErrExtraEndpointsRequireLighthouse = errors.New("advanced.extra_endpoints requires the lighthouse role")

// ValidateRoleReachability rejects role/reachability combinations that
// would result in a silently-useless host. role=lighthouse and role=relay
// must both ship with a routable public_ip and a non-zero listen_port —
// otherwise peer config.yml renders an empty static_host_map and the host
// is never dialed (issue #94). advanced.extra_endpoints, the other half of
// what peers dial, is only meaningful on a lighthouse and must not repeat its
// public endpoint; their syntax is ValidateHostAdvanced's job.
func ValidateRoleReachability(role HostRole, publicIP string, listenPort int, adv *HostAdvanced) error {
	hasExtra := adv != nil && len(adv.ExtraEndpoints) > 0
	if hasExtra && !role.Lighthouse() {
		return ErrExtraEndpointsRequireLighthouse
	}
	if !role.Lighthouse() && !role.Relay() {
		return nil
	}
	if strings.TrimSpace(publicIP) == "" {
		return ErrRoleRequiresPublicIP
	}
	if listenPort == 0 {
		return ErrRoleRequiresListenPort
	}
	if hasExtra {
		return extraEndpointsRepeatPublic(publicIP, listenPort, adv.ExtraEndpoints)
	}
	return nil
}

type Host struct {
	ID                  string     `json:"id"`
	NetworkID           string     `json:"network_id"`
	CAID                string     `json:"ca_id,omitempty"`
	Name                string     `json:"name"`
	NebulaIPs           []string   `json:"nebula_ips"`
	Groups              []string   `json:"groups"`
	UnsafeNetworks      []string   `json:"unsafe_networks,omitempty"`
	Role                HostRole   `json:"role"`
	IsLighthouse        bool       `json:"is_lighthouse"`
	IsRelay             bool       `json:"is_relay"`
	PublicIP            string     `json:"public_ip,omitempty"`
	ListenPort          int        `json:"listen_port,omitempty"`
	Status              HostStatus `json:"status"`
	CertFingerprint     string     `json:"cert_fingerprint,omitempty"`
	PrevCertFingerprint string     `json:"prev_cert_fingerprint,omitempty"`
	CertExpiresAt       *time.Time `json:"cert_expires_at,omitempty"`
	CertRotatedAt       *time.Time `json:"cert_rotated_at,omitempty"`
	PendingRekey        bool       `json:"pending_rekey,omitempty"`
	SigningPubPEM       string     `json:"signing_pub_pem,omitempty"`
	LastSeenAt          *time.Time `json:"last_seen_at,omitempty"`
	// NebulaVersion and NebulaOS are what the host's agent last reported;
	// only the agent runtime report writes them.
	NebulaVersion    string     `json:"nebula_version,omitempty"`
	NebulaOS         string     `json:"nebula_os,omitempty"`
	NebulaReportedAt *time.Time `json:"nebula_reported_at,omitempty"`
	// NebulaRestartPendingAt is set while a delivered config waits for a
	// Nebula restart; only the agent report and the operator's clear write it.
	NebulaRestartPendingAt *time.Time    `json:"nebula_restart_pending_at,omitempty"`
	Advanced               *HostAdvanced `json:"advanced,omitempty"`
	Kind                   HostKind      `json:"kind"`
	Variant                HostVariant   `json:"variant,omitempty"`
	CreatedAt              time.Time     `json:"created_at"`
	UpdatedAt              time.Time     `json:"updated_at"`
}

// CanReenroll excludes mobile bundles and hosts without a signing CA.
// Legacy agents may have an empty kind.
func (h *Host) CanReenroll() bool {
	return h.CAID != "" && (h.Kind == HostKindAgent || h.Kind == "") &&
		(h.Status == HostStatusPending || h.Status == HostStatusEnrolled)
}

// MaxAddressesPerHost is the maximum number of overlay addresses a host can have.
// This is a soft limit to prevent cert bloat; Nebula v2 certs have no hard limit
// but practical deployments should not exceed this without good reason.
const MaxAddressesPerHost = 16

// MaxUnsafeNetworksPerHost caps the prefixes a single host may advertise.
// Like MaxAddressesPerHost this is a cert-bloat guard rather than a Nebula
// limit: unsafe networks ride inside the signed certificate and are handed to
// every peer that completes a handshake.
const MaxUnsafeNetworksPerHost = 16

// UnsafeRoute is a single "unsafe route" entry: traffic for `Route` is sent
// through the host with Nebula IP `Via`. See Nebula's tun.unsafe_routes.
//
// This is the *consumer* half of an unsafe route: it tells this host to send
// traffic for Route into the tunnel toward Via. The *provider* half lives in
// Host.UnsafeNetworks on the gateway, because Nebula authorizes routing on the
// certificate: a via node that does not carry the prefix in its cert silently
// refuses to route, and its peers drop the reply as ErrInvalidLocalIP. The two
// halves are configured independently and both are required.
type UnsafeRoute struct {
	Route string `json:"route" yaml:"route"` // CIDR
	Via   string `json:"via" yaml:"via"`     // Nebula IP of the gateway host
}

// HostFirewallRule is a single per-host inbound firewall rule, appended
// after the network-wide policy in the rendered Nebula config. Group "any"
// renders as `host: any` (match every peer), mirroring the network policy.
//
// Cidr and LocalCidr map to Nebula's `cidr` and `local_cidr` rule fields.
// Nebula OR's the peer selectors (`host` / `group` / `groups` / `cidr`) and
// AND's `local_cidr` into whichever selector matched, so a rule carries
// exactly one peer selector — either Group or Cidr, never both, since the two
// together would widen the rule to "group OR cidr" rather than narrow it.
// LocalCidr is an independent constraint on the local (this host) address and
// may accompany either selector.
type HostFirewallRule struct {
	Port  string `json:"port" yaml:"port"`   // "any", a port, or a range "a-b"
	Proto string `json:"proto" yaml:"proto"` // any | tcp | udp | icmp
	Group string `json:"group" yaml:"group"`
	// Cidr restricts the rule to peers whose Nebula address falls inside the
	// prefix: a CIDR, or "any" for any address of any family.
	Cidr string `json:"cidr,omitempty" yaml:"cidr,omitempty"`
	// LocalCidr restricts the rule to traffic whose local address falls
	// inside the prefix: a CIDR, or "any". Needed to reach addresses served
	// via unsafe_routes, which Nebula excludes by default.
	LocalCidr string `json:"local_cidr,omitempty" yaml:"local_cidr,omitempty"`
}

// MaxHostFirewallRules caps advanced.firewall_inbound per host. Generous
// relative to real use, but bounded so a single host cannot bloat its
// rendered config without limit.
const MaxHostFirewallRules = 64

// HostAdvanced groups optional per-host overrides for the rendered Nebula
// config. All fields are optional. A field set to its zero value means
// "inherit network default"; a field set to a non-zero value overrides.
//
// Punchy and PunchyRespond are tri-state pointers so an operator can
// explicitly disable hole-punching for a host (false) without it being
// indistinguishable from "not set".
//
// PunchyRespond maps to Nebula's punchy.respond. With it enabled a host that
// cannot be reached inbound will connect back out to the peer that tried,
// which is what makes a host behind a difficult (symmetric) NAT reachable
// without waiting for it to initiate traffic on its own.
type HostAdvanced struct {
	Punchy          *bool              `json:"punchy,omitempty" yaml:"punchy,omitempty"`
	PunchyRespond   *bool              `json:"punchy_respond,omitempty" yaml:"punchy_respond,omitempty"`
	ListenHost      string             `json:"listen_host,omitempty" yaml:"listen_host,omitempty"`
	MTU             int                `json:"mtu,omitempty" yaml:"mtu,omitempty"`
	TunDevice       string             `json:"tun_device,omitempty" yaml:"tun_device,omitempty"`
	UnsafeRoutes    []UnsafeRoute      `json:"unsafe_routes,omitempty" yaml:"unsafe_routes,omitempty"`
	FirewallInbound []HostFirewallRule `json:"firewall_inbound,omitempty" yaml:"firewall_inbound,omitempty"`
	// NebulaVersion is the Nebula release an operator says the host runs,
	// for hosts without an agent to report it (mobile clients). A version
	// the agent reported takes precedence (nebulacompat.Effective).
	NebulaVersion string `json:"nebula_version,omitempty" yaml:"nebula_version,omitempty"`

	// Routines is Nebula's `routines`: how many reader/writer routine pairs
	// run. Zero inherits Nebula's default of 1. Every supported release
	// reads it.
	Routines int `json:"routines,omitempty" yaml:"routines,omitempty"`
	// UDPOffloads and TunOffloads are listen.udp_offloads and
	// tun.use_offloads (Linux, Nebula 1.12+, restart-only).
	UDPOffloads *bool `json:"udp_offloads,omitempty" yaml:"udp_offloads,omitempty"`
	TunOffloads *bool `json:"tun_offloads,omitempty" yaml:"tun_offloads,omitempty"`
	// PinThreads, PinThreadsKey and CPUAffinity are tun.pin_threads,
	// tun.pin_threads_key and tun.cpu_affinity (Linux, Nebula 1.12+,
	// restart-only). They only take effect with Routines above 1.
	PinThreads    *bool  `json:"pin_threads,omitempty" yaml:"pin_threads,omitempty"`
	PinThreadsKey string `json:"pin_threads_key,omitempty" yaml:"pin_threads_key,omitempty"`
	CPUAffinity   []int  `json:"cpu_affinity,omitempty" yaml:"cpu_affinity,omitempty"`
	// LocalAPIControlEnabled and LocalAPIControlGroup are
	// local_api.control.enabled and local_api.control.group (Nebula 1.12+).
	// Nebula enables the control socket by default.
	LocalAPIControlEnabled *bool  `json:"local_api_control_enabled,omitempty" yaml:"local_api_control_enabled,omitempty"`
	LocalAPIControlGroup   string `json:"local_api_control_group,omitempty" yaml:"local_api_control_group,omitempty"`

	// ExtraEndpoints are further "IP:PORT" underlay addresses of a
	// lighthouse, rendered in every peer's static_host_map after
	// public_ip:listen_port; Nebula tries each one when it builds a tunnel.
	// A lighthouse behind NAT lists its LAN address here for the peers on
	// that LAN: their packets to the public address only arrive if the
	// router hairpins them, and the replies are lost whenever the lighthouse
	// routes them back by another path. Only lighthouses may set it
	// (ValidateRoleReachability).
	ExtraEndpoints []string `json:"extra_endpoints,omitempty" yaml:"extra_endpoints,omitempty"`
}

// MaxExtraEndpoints caps advanced.extra_endpoints: every peer in the network
// renders and dials each entry.
const MaxExtraEndpoints = 8

// AdvertiseEndpoints returns the public_ip:listen_port a relay reports to the
// lighthouses, or nil for any other host. Peers learn a relay's address from
// the lighthouses, which behind NAT only see the port the router picked for
// outgoing traffic, not the one it forwards to the relay. A lighthouse needs
// none: peers already have its LighthouseEndpoints.
func (h *Host) AdvertiseEndpoints() []string {
	if h == nil || h.IsLighthouse || !h.IsRelay || h.PublicIP == "" || h.ListenPort == 0 {
		return nil
	}
	return []string{net.JoinHostPort(h.PublicIP, strconv.Itoa(h.ListenPort))}
}

// LighthouseEndpoints returns the underlay addresses peers dial to reach h,
// public_ip:listen_port first and then advanced.extra_endpoints, or nil when
// h is not a lighthouse that peers can locate.
func (h *Host) LighthouseEndpoints() []string {
	if h == nil || !h.IsLighthouse || h.PublicIP == "" || len(h.NebulaIPs) == 0 {
		return nil
	}
	port := h.ListenPort
	if port == 0 {
		port = 4242
	}
	endpoints := []string{net.JoinHostPort(h.PublicIP, strconv.Itoa(port))}
	if h.Advanced != nil {
		endpoints = append(endpoints, h.Advanced.ExtraEndpoints...)
	}
	return endpoints
}
