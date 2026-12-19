package web

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/forgekeep/nebula-mesh/internal/models"
)

func TestFirstAvailableIP(t *testing.T) {
	for _, tc := range []struct {
		cidr string
		used []string
		want string
	}{
		{"10.0.0.0/30", nil, "10.0.0.1"},
		{"10.0.0.0/30", []string{"10.0.0.1", "10.0.0.2"}, ""},
		{"10.0.0.0/31", []string{"10.0.0.0"}, "10.0.0.1"},
		{"10.0.0.7/32", nil, "10.0.0.7"},
		{"2001:db8::/64", []string{"2001:0db8::", "2001:db8::1"}, "2001:db8::2"},
	} {
		got := firstAvailableIP(netip.MustParsePrefix(tc.cidr), nil, tc.used)
		if tc.want == "" {
			require.False(t, got.IsValid())
		} else {
			require.Equal(t, tc.want, got.String())
		}
	}
}

// SEC-TENANT-001: derive the network from the authorized host and reject
// arbitrary CIDRs even when the requester owns the host.
func TestHostAvailableIP(t *testing.T) {
	w, s := newSettingsWeb(t)
	bob, _, own := twoTenants(t, w, s)
	ctx := t.Context()
	req := httptest.NewRequest(http.MethodGet, "/ui/hosts/"+own+"/edit", nil)
	req.AddCookie(bob)
	page := httptest.NewRecorder()
	w.ServeHTTP(page, req)
	require.Equal(t, http.StatusOK, page.Code)
	require.Contains(t, page.Body.String(), `name="nebula_ips"`)
	require.Contains(t, page.Body.String(), `data-action="suggest-ip"`)

	host, err := s.GetHost(ctx, own)
	require.NoError(t, err)
	host.NebulaIPs = []string{"10.0.0.1"}
	require.NoError(t, s.UpdateHost(ctx, host))
	require.NoError(t, s.CreateHost(ctx, &models.Host{
		ID: "other", Name: "other", CAID: host.CAID, NetworkID: host.NetworkID,
		NebulaIPs: []string{"10.0.0.2", "10.0.0.3"}, Role: models.HostRoleHost,
		Status: models.HostStatusPending, CreatedAt: time.Now(), UpdatedAt: time.Now(),
	}))
	get := func(query string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/ui/hosts/"+own+"/available-ip"+query, nil)
		req.AddCookie(bob)
		rec := httptest.NewRecorder()
		w.ServeHTTP(rec, req)
		return rec
	}
	rec := get("?exclude=10.0.0.4&exclude=10.0.0.5")
	require.Equal(t, http.StatusOK, rec.Code)
	require.JSONEq(t, `"10.0.0.6"`, rec.Body.String())
	require.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
	require.Equal(t, http.StatusBadRequest, get("?cidr=10.0.0.0/8").Code)

	network, err := s.GetNetwork(ctx, host.NetworkID)
	require.NoError(t, err)
	network.CIDRs = append(network.CIDRs, "192.0.2.0/30")
	require.NoError(t, s.UpdateNetwork(ctx, network))
	require.Equal(t, http.StatusBadRequest, get("").Code)
	require.JSONEq(t, `"192.0.2.1"`, get("?cidr=192.0.2.0/30").Body.String())
	require.Equal(t, http.StatusNoContent, get("?cidr=192.0.2.0/30&exclude=192.0.2.1&exclude=192.0.2.2").Code)

	// A stale host CA must not authorize suggestions from a reassigned network.
	network.CAID = "ca-a"
	require.NoError(t, s.UpdateNetwork(ctx, network))
	require.Equal(t, http.StatusForbidden, get("?cidr=192.0.2.0/30").Code)
}
