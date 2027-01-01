package configgen

import "github.com/forgekeep/nebula-mesh/internal/nebulacompat"

// LighthouseInfo describes a lighthouse node for config generation.
type LighthouseInfo struct {
	NebulaIPs  []string
	PublicAddr string // "1.2.3.4:4242"
	// ExtraAddrs are rendered after PublicAddr in the same static_host_map
	// entry (models.HostAdvanced.ExtraEndpoints).
	ExtraAddrs []string
}

// FirewallRule represents a single firewall rule. A rule carries exactly one
// peer selector — Group or Cidr — because Nebula OR's them; LocalCidr is an
// independent constraint AND'd into the matched selector.
type FirewallRule struct {
	Port      string // "any", "22", "443"
	Proto     string // "any", "tcp", "udp", "icmp"
	Group     string // "any", "admin", etc.
	Cidr      string // "", "any", "10.0.0.0/24" — remote (peer) address
	LocalCidr string // "", "any", "10.0.0.0/24" — local address
}

// AdvancedUnsafeRoute mirrors models.UnsafeRoute for the generator input.
type AdvancedUnsafeRoute struct {
	Route string
	Via   string
}

// MobileProfile enables defaults and settings used by Mobile Nebula clients.
// A nil profile preserves the agent configuration shape.
// HostDNS mirrors hostdns.Settings for the experimental `dns` stanza.
type HostDNS struct {
	Nameservers   []string
	MatchDomains  []string
	SearchDomains []string
}

type MobileProfile struct {
	DNSResolvers        []string
	MatchDomains        []string
	AllowPrivateRemotes bool
}

// GeneratorInput contains all parameters needed to generate a Nebula config.
type GeneratorInput struct {
	HostName         string
	NebulaIPs        []string
	IsLighthouse     bool
	IsRelay          bool
	CACertPath       string
	CertPath         string
	KeyPath          string
	ListenPort       int
	Lighthouses      []LighthouseInfo
	Relays           []string
	FirewallInbound  []FirewallRule
	FirewallOutbound []FirewallRule
	// HostFirewallInbound holds per-host inbound rules appended after the
	// network-wide FirewallInbound policy in the rendered config.
	HostFirewallInbound []FirewallRule
	Mobile              *MobileProfile
	// AdvertiseAddrs are "IP:PORT" underlay addresses the host reports to the
	// lighthouses in addition to the ones they discover.
	AdvertiseAddrs []string

	// Optional per-host overrides. Zero values mean "use the default".
	PunchyOverride *bool
	// PunchyRespondOverride maps to punchy.respond. Nil leaves Nebula's own
	// default (false) in place, so an unset override renders as before.
	PunchyRespondOverride *bool
	ListenHost            string
	MTU                   int
	TunDevice             string
	UnsafeRoutes          []AdvancedUnsafeRoute

	// Runtime is what the server knows about the host's Nebula release and
	// OS. The zero value renders the conservative config every supported
	// release understands: keys gated by a nebulacompat feature are emitted
	// only when Runtime.Check passes for it.
	Runtime nebulacompat.Runtime
	// Routines maps to `routines`; zero leaves Nebula's default of 1.
	Routines int
	// Gated by nebulacompat.FeatureOffloads.
	UDPOffloads *bool
	TunOffloads *bool
	// Gated by nebulacompat.FeaturePinThreads.
	PinThreads    *bool
	PinThreadsKey string
	CPUAffinity   []int
	// Gated by nebulacompat.FeatureLocalAPI.
	LocalAPIControlEnabled *bool
	LocalAPIControlGroup   string
	// HostDNS is the network's split DNS setting, gated by
	// nebulacompat.FeatureHostDNS. Nil or no nameservers renders nothing.
	HostDNS *HostDNS

	// Optional inline PEM blocks. When CACertPEM is non-empty, CertPEM and
	// KeyPEM must also be non-empty; all three are emitted as literal-block
	// scalars in the pki section. When empty, the path-based fields above
	// are used instead. Mobile Nebula clients use the inline form since
	// they import a self-contained YAML config.
	CACertPEM string
	CertPEM   string
	KeyPEM    string

	// Blocklist is the per-CA list of revoked certificate fingerprints.
	// Emitted as pki.blocklist in config.yml so the Nebula daemon rejects
	// handshakes from revoked peers (GHSA-cm26-5974-52h8).
	Blocklist []string
}
