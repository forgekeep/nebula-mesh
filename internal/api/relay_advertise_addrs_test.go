package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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
// in the relay's own config, delivered on the next agent poll, and has to leave
// it when the role does. The host starts from a previously acknowledged
// nonzero configuration version so the edit's invalidation is what triggers
// delivery.
func TestUpdateHost_RelayAdvertisesPublicEndpoint(t *testing.T) {
	srv, st := newTestServer(t)
	agent := enrolledFixture(t, srv)
	ctx := context.Background()
	host, err := st.GetHost(ctx, agent.hostID)
	require.NoError(t, err)
	enrollLighthouse(t, srv, host.NetworkID, "lh1", "lighthouse", "192.168.100.1", "203.0.113.10", "fp-lh")

	for i := 0; i < 3; i++ {
		require.NoError(t, st.BumpNetworkConfigVersion(ctx, host.NetworkID))
	}
	acknowledgedVersion, err := st.GetNetworkConfigVersion(ctx, host.NetworkID)
	require.NoError(t, err)
	require.Greater(t, acknowledgedVersion, 1)
	require.NoError(t, st.UpdateHostConfigVersion(ctx, host.ID, acknowledgedVersion))
	require.Empty(t, renderedAdvertiseAddrs(t, srv, host.ID))

	relay, publicIP, port := "relay", "203.0.113.50", 4242
	rec := patchHost(t, srv, host.ID, updateHostRequest{Role: &relay, PublicIP: &publicIP, ListenPort: &port})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Equal(t, []string{"203.0.113.50:4242"}, renderedAdvertiseAddrs(t, srv, host.ID))

	version, err := st.GetHostConfigVersion(ctx, host.ID)
	require.NoError(t, err)
	require.Zero(t, version, "the relay must be told to fetch its new config")

	pollReq := httptest.NewRequest(http.MethodGet, "/api/v1/agent/updates", nil)
	signPoll(t, pollReq, agent)
	pollRec := httptest.NewRecorder()
	srv.ServeHTTP(pollRec, pollReq)
	require.Equal(t, http.StatusOK, pollRec.Code, pollRec.Body.String())
	var updates agentUpdatesResponse
	require.NoError(t, json.NewDecoder(pollRec.Body).Decode(&updates))
	require.NotNil(t, updates.ConfigYAML, "the relay's next poll must deliver its new config")
	netVersion, err := st.GetNetworkConfigVersion(ctx, host.NetworkID)
	require.NoError(t, err)
	applied, err := st.GetHostConfigVersion(ctx, host.ID)
	require.NoError(t, err)
	require.Equal(t, netVersion, applied, "the poll must record delivery of the new config version")
	var delivered struct {
		Lighthouse struct {
			AdvertiseAddrs []string `yaml:"advertise_addrs"`
		} `yaml:"lighthouse"`
	}
	require.NoError(t, yaml.Unmarshal([]byte(*updates.ConfigYAML), &delivered))
	require.Equal(t, []string{"203.0.113.50:4242"}, delivered.Lighthouse.AdvertiseAddrs)

	plain := "host"
	rec = patchHost(t, srv, host.ID, updateHostRequest{Role: &plain})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Empty(t, renderedAdvertiseAddrs(t, srv, host.ID))
}
