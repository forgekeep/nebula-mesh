package api

import (
	"context"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func renderedAdvertiseAddrs(t *testing.T, srv *Server, hostID string) []string {
	t.Helper()
	ctx := context.Background()
	host, err := srv.store.GetHost(ctx, hostID)
	require.NoError(t, err)
	cfg, err := srv.renderHostConfig(ctx, host)
	require.NoError(t, err)
	var parsed struct {
		Lighthouse struct {
			AdvertiseAddrs []string `yaml:"advertise_addrs"`
		} `yaml:"lighthouse"`
	}
	require.NoError(t, yaml.Unmarshal(cfg, &parsed))
	return parsed.Lighthouse.AdvertiseAddrs
}

// TestUpdateHost_RelayAdvertisesPublicEndpoint: peers learn a relay's address
// only from the lighthouses, so the public endpoint an operator sets has to be
// in the relay's own config, and has to leave it when the role does.
func TestUpdateHost_RelayAdvertisesPublicEndpoint(t *testing.T) {
	srv, _ := newTestServer(t)
	netID := createNetwork(t, srv)
	enrollLighthouse(t, srv, netID, "lh1", "lighthouse", "192.168.100.1", "203.0.113.10", "fp-lh")
	host := createHostHelper(t, srv, netID, "relay-1", "192.168.100.20", nil)
	require.Empty(t, renderedAdvertiseAddrs(t, srv, host.ID))

	relay, publicIP, port := "relay", "203.0.113.50", 4242
	rec := patchHost(t, srv, host.ID, updateHostRequest{Role: &relay, PublicIP: &publicIP, ListenPort: &port})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Equal(t, []string{"203.0.113.50:4242"}, renderedAdvertiseAddrs(t, srv, host.ID))

	version, err := srv.store.GetHostConfigVersion(context.Background(), host.ID)
	require.NoError(t, err)
	require.Zero(t, version, "the relay must be told to fetch its new config")

	plain := "host"
	rec = patchHost(t, srv, host.ID, updateHostRequest{Role: &plain})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Empty(t, renderedAdvertiseAddrs(t, srv, host.ID))
}
