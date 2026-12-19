package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/forgekeep/nebula-mesh/internal/models"
	"github.com/forgekeep/nebula-mesh/internal/store"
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

// SEC-TENANT-001: the New Host form has no host ID, so the suggestion endpoint
// authorizes the selected network with the same ownership rule as host creation.
func TestHostAvailableIPForNewHost(t *testing.T) {
	w, s := newSettingsWeb(t)
	bob, foreignHost, ownHost := twoTenants(t, w, s)
	ctx := t.Context()
	own, err := s.GetHost(ctx, ownHost)
	require.NoError(t, err)
	foreign, err := s.GetHost(ctx, foreignHost)
	require.NoError(t, err)

	get := func(cookie *http.Cookie, query string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/ui/hosts/available-ip"+query, nil)
		req.AddCookie(cookie)
		rec := httptest.NewRecorder()
		w.ServeHTTP(rec, req)
		return rec
	}

	rec := get(bob, "?network_id="+own.NetworkID)
	require.Equal(t, http.StatusOK, rec.Code)
	require.JSONEq(t, `"10.0.0.1"`, rec.Body.String())
	require.Equal(t, "no-store", rec.Header().Get("Cache-Control"))

	rec = get(bob, "?network_id="+own.NetworkID+"&exclude=10.0.0.1&exclude=10.0.0.2")
	require.JSONEq(t, `"10.0.0.3"`, rec.Body.String())

	require.Equal(t, http.StatusBadRequest, get(bob, "").Code)
	require.Equal(t, http.StatusNotFound, get(bob, "?network_id=missing").Code)
	require.Equal(t, http.StatusBadRequest, get(bob, "?network_id="+own.NetworkID+"&cidr=10.0.0.0/8").Code)
	require.Equal(t, http.StatusForbidden, get(bob, "?network_id="+foreign.NetworkID).Code)
	require.NotContains(t, get(bob, "?network_id="+foreign.NetworkID).Body.String(), foreign.Name)

	root := authedSession(t, s, "root", "admin")
	require.Equal(t, http.StatusOK, get(root, "?network_id="+foreign.NetworkID).Code)

	// A reassigned network CA must stop authorizing its former owner.
	network, err := s.GetNetwork(ctx, own.NetworkID)
	require.NoError(t, err)
	network.CAID = "ca-a"
	require.NoError(t, s.UpdateNetwork(ctx, network))
	require.Equal(t, http.StatusForbidden, get(bob, "?network_id="+own.NetworkID).Code)
}

func TestHostAvailableIPNewNetworkMultipleCIDRsAndExhaustion(t *testing.T) {
	w, s := newSettingsWeb(t)
	bob, _, ownHost := twoTenants(t, w, s)
	ctx := t.Context()
	host, err := s.GetHost(ctx, ownHost)
	require.NoError(t, err)
	network, err := s.GetNetwork(ctx, host.NetworkID)
	require.NoError(t, err)
	network.CIDRs = []string{"10.0.0.0/30", "2001:db8::/126"}
	require.NoError(t, s.UpdateNetwork(ctx, network))
	host.NebulaIPs = []string{"10.0.0.1"}
	require.NoError(t, s.UpdateHost(ctx, host))

	get := func(query string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/ui/hosts/available-ip?network_id="+network.ID+query, nil)
		req.AddCookie(bob)
		rec := httptest.NewRecorder()
		w.ServeHTTP(rec, req)
		return rec
	}

	require.Equal(t, http.StatusBadRequest, get("").Code)
	rec := get("&cidr=10.0.0.0/30")
	require.Equal(t, http.StatusOK, rec.Code)
	require.JSONEq(t, `"10.0.0.2"`, rec.Body.String())
	require.Equal(t, http.StatusNoContent, get("&cidr=10.0.0.0/30&exclude=10.0.0.2").Code)

	rec = get("&cidr=2001:db8::/126")
	require.Equal(t, http.StatusOK, rec.Code)
	require.JSONEq(t, `"2001:db8::"`, rec.Body.String())
	require.Equal(t, http.StatusNoContent,
		get("&cidr=2001:db8::/126&exclude=2001:db8::&exclude=2001:db8::1&exclude=2001:db8::2&exclude=2001:db8::3").Code)
}

func TestHostFormsOfferFreeIPSuggestions(t *testing.T) {
	w, s := newTestWeb(t)
	cookies := loginSession(t, w)
	ctx := context.Background()
	require.NoError(t, s.CreateNetwork(ctx, &models.Network{
		ID: "net-other", Name: "other", CIDRs: []string{"10.1.0.0/24"}, CreatedAt: time.Now(),
	}))
	require.NoError(t, s.CreateNetwork(ctx, &models.Network{
		ID: "net-suggest", Name: "suggest", CIDRs: []string{"10.0.0.0/24", "2001:db8::/64"},
		CreatedAt: time.Now(),
	}))
	host := &models.Host{
		ID: "host-suggest", NetworkID: "net-suggest", Name: "suggest-host",
		NebulaIPs: []string{"10.0.0.1"}, Role: models.HostRoleHost,
		Status: models.HostStatusPending, CreatedAt: time.Now(), UpdatedAt: time.Now(),
	}
	require.NoError(t, s.CreateHost(ctx, host))

	for _, path := range []string{"/ui/hosts/new", "/ui/hosts/host-suggest/edit"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		for _, c := range cookies {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		w.ServeHTTP(rec, req)
		require.Equal(t, http.StatusOK, rec.Code)
		body := rec.Body.String()
		require.Contains(t, body, `data-action="suggest-ip"`)
		require.Contains(t, body, `id="ip-feedback"`)
		require.Contains(t, body, `data-action="add-ip"`)
		require.Contains(t, body, `parent_cidr_`)
		if path == "/ui/hosts/new" {
			require.Contains(t, body, `data-cidrs="10.0.0.0/24;2001:db8::/64"`)
			t.Run("network switch", func(t *testing.T) {
				if exec.Command("node", "-e", "require.resolve('jsdom')").Run() != nil {
					t.Skip("requires Node and jsdom")
				}
				cmd := exec.CommandContext(t.Context(), "node", "testdata/host_ip.cjs")
				cmd.Stdin = strings.NewReader(body)
				out, err := cmd.CombinedOutput()
				require.NoError(t, err, "%s", out)
			})
		}
	}

	csrf, updated := getCSRFTokenFromCookies(t, w, "/ui/hosts", cookies)
	form := url.Values{
		"network_id": {"net-suggest"},
		"name":       {"multi-rows"},
		"nebula_ips": {"10.0.0.1", "2001:db8::5"},
		"role":       {"host"},
		"_csrf":      {csrf},
	}
	req := httptest.NewRequest(http.MethodPost, "/ui/hosts", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, c := range updated {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	w.ServeHTTP(rec, req)
	require.Equal(t, http.StatusBadRequest, rec.Code)
	body := rec.Body.String()
	require.Contains(t, body, `value="10.0.0.1"`)
	require.Contains(t, body, `value="2001:db8::5"`)
	require.Contains(t, body, `name="parent_cidr_0"`)
	require.Contains(t, body, `name="parent_cidr_1"`)
	require.Equal(t, 2, strings.Count(body, `data-action="suggest-ip"`))
}

// Commit a competing claim immediately after the handler reads available IPs.
type claimAfterList struct {
	store.Store
	claim *models.Host
}

func (s *claimAfterList) ListHosts(ctx context.Context, f store.HostFilter) ([]*models.Host, error) {
	hosts, err := s.Store.ListHosts(ctx, f)
	if err == nil && s.claim != nil {
		err = s.CreateHost(ctx, s.claim)
		s.claim = nil
	}
	return hosts, err
}

// A suggestion is not a reservation: a second host claiming the same address
// must be rejected on submission and the form must explain the conflict.
func TestHostCreateRejectsAddressClaimedAfterSuggestion(t *testing.T) {
	w, s := newTestWeb(t)
	cookies := loginSession(t, w)
	ctx := context.Background()
	seedActiveCA(t, s, "ca-conflict", "admin-test-id", "conflict-ca")
	require.NoError(t, s.CreateNetwork(ctx, &models.Network{
		ID: "net-conflict", Name: "conflict", CIDRs: []string{"10.0.0.0/24", "2001:db8::/64"},
		CAID: "ca-conflict", CreatedAt: time.Now(),
	}))
	for _, tc := range []struct {
		kind, ip string
		race     bool
	}{
		{"agent", "10.0.0.1", false}, {"agent", "10.0.0.2", true}, {"mobile", "10.0.0.3", true}, {"agent", "2001:db8::1", false},
	} {
		t.Run(tc.ip, func(t *testing.T) {
			other := &models.Host{ID: "existing-" + tc.ip, Name: "existing-" + tc.ip, NetworkID: "net-conflict", CAID: "ca-conflict", NebulaIPs: []string{tc.ip}, Role: models.HostRoleHost, Status: models.HostStatusPending, CreatedAt: time.Now(), UpdatedAt: time.Now()}
			if tc.ip == "2001:db8::1" {
				other.NebulaIPs = []string{"2001:0db8::1"}
			}
			csrf, updated := getCSRFTokenFromCookies(t, w, "/ui/hosts", cookies)
			if tc.race {
				w.store = &claimAfterList{Store: s, claim: other}
				defer func() { w.store = s }()
			} else {
				require.NoError(t, s.CreateHost(ctx, other))
			}
			form := url.Values{
				"network_id": {"net-conflict"},
				"name":       {"new-host"},
				"nebula_ips": {tc.ip}, "kind": {tc.kind}, "variant": {"ios"},
				"role":  {"host"},
				"_csrf": {csrf},
			}
			req := httptest.NewRequest(http.MethodPost, "/ui/hosts", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			for _, c := range updated {
				req.AddCookie(c)
			}
			rec := httptest.NewRecorder()
			w.ServeHTTP(rec, req)
			_, err := s.GetHost(ctx, other.ID)
			require.NoError(t, err)
			require.Equal(t, http.StatusBadRequest, rec.Code)
			body := rec.Body.String()
			require.Contains(t, body, "already assigned")
			require.Contains(t, body, `value="new-host"`)
			require.Contains(t, body, `value="`+tc.ip+`"`)
		})
	}
}
