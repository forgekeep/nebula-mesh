package configinput

import (
	"context"
	"errors"
	"fmt"

	"github.com/forgekeep/nebula-mesh/internal/configgen"
	"github.com/forgekeep/nebula-mesh/internal/store"
)

// NetworkFirewall resolves the network's stored firewall policy into generator
// rules. A network that never stored one gets the baseline. Any other failure
// is an error, never the baseline: a policy that cannot be read or rendered
// must not turn into a different one. ErrFirewallPolicy marks the policies
// that an operator has to correct.
func NetworkFirewall(ctx context.Context, source interface {
	GetNetworkConfig(ctx context.Context, networkID, key string) (string, error)
}, networkID string) (inbound, outbound []configgen.FirewallRule, err error) {
	stored, err := source.GetNetworkConfig(ctx, networkID, "firewall")
	if errors.Is(err, store.ErrNotFound) {
		return configgen.DefaultFirewallInbound, configgen.DefaultFirewallOutbound, nil
	}
	if err != nil {
		return nil, nil, fmt.Errorf("get network firewall: %w", err)
	}
	return configgen.FirewallRulesFromJSON(stored)
}
