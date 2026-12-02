package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/forgekeep/nebula-mesh/internal/models"
	"github.com/forgekeep/nebula-mesh/internal/store"
)

// ownerDisableInterleavingUnblockStore commits an administrator's
// DisableOperator immediately before the unblock mutation runs, which is the
// window between bearerAuth and the state change.
type ownerDisableInterleavingUnblockStore struct {
	store.Store
	disable func(context.Context) error
}

func (r *ownerDisableInterleavingUnblockStore) UnblockHostForOperator(ctx context.Context, operatorID, hostID string) (*models.Host, error) {
	if err := r.disable(ctx); err != nil {
		return nil, err
	}
	return r.Store.UnblockHostForOperator(ctx, operatorID, hostID)
}

// SEC-TENANT-001: an UNBLOCK that the owner was authorized for must not commit
// after DisableOperator. The store decides active ownership inside the unblock
// transaction, so the stale request fails and the host stays blocked.
func TestUnblockHost_SEC_TENANT_001_RejectsOwnerDisabledBeforeMutation(t *testing.T) {
	for _, mode := range []string{"stale", "fresh"} {
		t.Run(mode, func(t *testing.T) {
			srv, st := newTestServer(t)
			ownerKey, owner, ca := createOperatorWithCA(t, srv)
			ctx := t.Context()

			_, hostID := seedNetworkAndHost(t, st, ca.ID, "unblock-owner-disable", "10.246.0.0/24", "10.246.0.20")
			blocked, err := st.BlockHostForOperator(ctx, owner.ID, hostID, "fixture block")
			require.NoError(t, err)
			require.Equal(t, models.HostStatusBlocked, blocked.Status)

			if mode == "stale" {
				srv.store = &ownerDisableInterleavingUnblockStore{
					Store:   st,
					disable: func(ctx context.Context) error { return st.DisableOperator(ctx, owner.ID) },
				}
			} else {
				// Negative control: disable before the request reaches
				// bearerAuth, so the key itself must be rejected.
				require.NoError(t, st.DisableOperator(ctx, owner.ID))
			}

			req := httptest.NewRequest(http.MethodPost, "/api/v1/hosts/"+hostID+"/unblock", nil)
			req.Header.Set("Authorization", "Bearer "+ownerKey)
			rec := httptest.NewRecorder()
			srv.ServeHTTP(rec, req)

			want := http.StatusForbidden
			if mode == "fresh" {
				want = http.StatusUnauthorized
			}
			require.Equal(t, want, rec.Code)

			got, err := st.GetHost(ctx, hostID)
			require.NoError(t, err)
			require.Equal(t, models.HostStatusBlocked, got.Status, "host must stay blocked after a rejected unblock")

			entries, err := st.ListAuditEntries(ctx, store.AuditFilter{Action: "host.unblock", Limit: 10})
			require.NoError(t, err)
			require.Empty(t, entries, "a rejected unblock must not be audited as a successful unblock")
		})
	}
}
