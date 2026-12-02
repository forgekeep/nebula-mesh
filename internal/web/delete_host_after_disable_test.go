package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/forgekeep/nebula-mesh/internal/models"
	"github.com/forgekeep/nebula-mesh/internal/store"
)

// ownerDisableInterleavingWebStore commits DisableOperator immediately before
// the delete mutation, which is the window between session authentication and
// the handler's mutating SQL.
type ownerDisableInterleavingWebStore struct {
	store.Store
	disable func(context.Context) error
}

func (r *ownerDisableInterleavingWebStore) DeleteHostForOperator(ctx context.Context, operatorID, hostID, reason string) (*models.Host, error) {
	if err := r.disable(ctx); err != nil {
		return nil, err
	}
	return r.Store.DeleteHostForOperator(ctx, operatorID, hostID, reason)
}

// SEC-TENANT-001: the Web adapter shares the store's in-transaction
// active-owner check, so a session owner disabled before the mutation cannot
// delete the host despite holding a valid session and CSRF token.
func TestWebHostDelete_SEC_TENANT_001_RejectsOwnerDisabledBeforeMutation(t *testing.T) {
	w, s := newSettingsWeb(t)
	owner := authedSession(t, s, "delete-owner", models.OperatorRoleUser)
	_, netID, hostID := seedTenant(t, s, "op-delete-owner", "delete-owner")
	version, err := s.GetNetworkConfigVersion(t.Context(), netID)
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodDelete, "/ui/hosts/"+hostID, nil)
	csrf, cookies := getCSRFTokenFromCookies(t, w, "/ui/hosts/"+hostID, []*http.Cookie{owner})

	w.store = &ownerDisableInterleavingWebStore{
		Store:   s,
		disable: func(ctx context.Context) error { return s.DisableOperator(ctx, "op-delete-owner") },
	}

	req.Header.Set("X-CSRF-Token", csrf)
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	w.ServeHTTP(rec, req)

	require.Equal(t, http.StatusForbidden, rec.Code, "a disabled owner must be denied")
	host, err := s.GetHost(t.Context(), hostID)
	require.NoError(t, err, "host must survive a rejected delete")
	require.Equal(t, models.HostStatusPending, host.Status)

	blocklist, err := s.GetBlocklist(t.Context())
	require.NoError(t, err)
	require.Empty(t, blocklist)

	after, err := s.GetNetworkConfigVersion(t.Context(), netID)
	require.NoError(t, err)
	require.Equal(t, version, after, "config version must not be bumped")
}
