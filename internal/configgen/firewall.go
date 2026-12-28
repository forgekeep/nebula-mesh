package configgen

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/forgekeep/nebula-mesh/internal/models"
)

// ErrFirewallPolicy reports a stored network firewall policy that has no
// faithful rendering.
var ErrFirewallPolicy = errors.New("network firewall policy cannot be rendered")

// DefaultFirewallInbound and DefaultFirewallOutbound are the baseline policy a
// host receives when its network has no stored firewall rules: ICMP-only
// inbound (ping) and allow-all outbound. These are the values the management
// server emitted for every host before per-network firewall rules were wired
// through to generated configs.
var (
	DefaultFirewallInbound  = []FirewallRule{{Port: "any", Proto: "icmp", Group: "any"}}
	DefaultFirewallOutbound = []FirewallRule{{Port: "any", Proto: "any", Group: "any"}}
)

// storedFirewallRules mirrors the JSON the management API persists under the
// network_config "firewall" key.
type storedFirewallRules struct {
	Inbound  []storedFirewallRule `json:"inbound"`
	Outbound []storedFirewallRule `json:"outbound"`
}

type storedFirewallRule struct {
	Port      string `json:"port"`
	Proto     string `json:"proto"`
	Group     string `json:"group"`
	Cidr      string `json:"cidr,omitempty"`
	LocalCidr string `json:"local_cidr,omitempty"`
}

// FirewallRulesFromJSON converts the management API's stored firewall JSON
// into generator rules.
//
// It returns the safe defaults together with a nil error when jsonStr is
// empty or declares no rules at all — a network with no policy legitimately
// gets the baseline, which is not an error condition.
//
// It returns no rules and an error wrapping ErrFirewallPolicy when the JSON is
// malformed or any rule is unusable (a port or proto Nebula cannot parse, no
// peer selector, or an unparseable cidr/local_cidr). The missing selector in
// particular is the work-322fy footgun: Nebula rejects a rule with neither
// group nor host, failing the whole config on load.
//
// The caller must not render the baseline in its place: that would close the
// services the policy opens and lift its outbound restrictions. Without a
// config, a host keeps the last one it applied.
func FirewallRulesFromJSON(jsonStr string) (inbound, outbound []FirewallRule, err error) {
	if jsonStr == "" {
		return DefaultFirewallInbound, DefaultFirewallOutbound, nil
	}
	var stored storedFirewallRules
	if uerr := json.Unmarshal([]byte(jsonStr), &stored); uerr != nil {
		return nil, nil, fmt.Errorf("%w: parse firewall rules: %w", ErrFirewallPolicy, uerr)
	}
	if len(stored.Inbound) == 0 && len(stored.Outbound) == 0 {
		return DefaultFirewallInbound, DefaultFirewallOutbound, nil
	}
	in, ierr := convertStoredRules("inbound", stored.Inbound)
	if ierr != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrFirewallPolicy, ierr)
	}
	out, oerr := convertStoredRules("outbound", stored.Outbound)
	if oerr != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrFirewallPolicy, oerr)
	}
	return in, out, nil
}

func convertStoredRules(direction string, in []storedFirewallRule) ([]FirewallRule, error) {
	out := make([]FirewallRule, 0, len(in))
	for i, r := range in {
		r.Port = normalizeStoredPort(r.Port)
		// Mirror the API write-time validation: a rule missing any selector
		// or with a port or proto Nebula cannot parse would render a config
		// Nebula rejects.
		if err := validateStoredPortProto(r.Port, r.Proto); err != nil {
			return nil, fmt.Errorf("%s rule %d: %w", direction, i, err)
		}
		if r.Group == "" && r.Cidr == "" {
			return nil, fmt.Errorf("%s rule %d: a group or cidr must be set", direction, i)
		}
		// Nebula OR's group and cidr, so a rule carrying both matches more
		// than either alone. Refuse rather than render the wider rule.
		if r.Group != "" && r.Cidr != "" {
			return nil, fmt.Errorf("%s rule %d: group and cidr are mutually exclusive", direction, i)
		}
		if err := validateStoredCIDR(r.Cidr); err != nil {
			return nil, fmt.Errorf("%s rule %d: cidr: %w", direction, i, err)
		}
		if err := validateStoredCIDR(r.LocalCidr); err != nil {
			return nil, fmt.Errorf("%s rule %d: local_cidr: %w", direction, i, err)
		}
		// storedFirewallRule and FirewallRule share the same field layout;
		// the conversion drops only the json tags.
		out = append(out, FirewallRule(r))
	}
	return out, nil
}

// normalizeStoredPort drops the plus sign that Nebula 1.10 accepts before a
// port ("+443", "+80-+90") and newer releases refuse. The API stored any
// non-empty port, so a policy that works today can have one.
func normalizeStoredPort(port string) string {
	if !strings.Contains(port, "+") {
		return port
	}
	lo, hi, isRange := strings.Cut(port, "-")
	if !isRange {
		return trimPortSign(port)
	}
	return trimPortSign(strings.Trim(lo, " ")) + "-" + trimPortSign(strings.Trim(hi, " "))
}

func trimPortSign(port string) string {
	digits, signed := strings.CutPrefix(port, "+")
	if _, err := strconv.ParseUint(digits, 10, 16); !signed || err != nil {
		return port
	}
	return digits
}

// validateStoredPortProto accepts what every supported Nebula release loads.
// For ICMP that includes a number out of range: 1.10 loads it and matches no
// ICMP packet with it, and newer releases ignore the port of an ICMP rule. It
// is rendered as stored, because "any" would open ICMP on 1.10.
func validateStoredPortProto(port, proto string) error {
	err := models.ValidateFirewallPortProto(port, proto)
	if err == nil || proto != "icmp" {
		return err
	}
	lo, hi, isRange := strings.Cut(port, "-")
	if !isRange {
		if _, parseErr := strconv.Atoi(port); parseErr != nil {
			return err
		}
		return nil
	}
	// 1.10 refuses a descending range, and drops the bits of a bound over 32,
	// which can turn a range around.
	first, loErr := strconv.ParseInt(strings.Trim(lo, " "), 10, 32)
	last, hiErr := strconv.ParseInt(strings.Trim(hi, " "), 10, 32)
	if loErr != nil || hiErr != nil || first > last {
		return err
	}
	return nil
}

// validateStoredCIDR accepts an unset field, the literal "any", or a prefix
// Nebula can parse. Anything else would fail the agent's config load.
func validateStoredCIDR(value string) error {
	if value == "" || value == "any" {
		return nil
	}
	if _, err := netip.ParsePrefix(value); err != nil {
		return fmt.Errorf("%q is not a CIDR or \"any\"", value)
	}
	return nil
}
