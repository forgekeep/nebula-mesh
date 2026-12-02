package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/forgekeep/nebula-mesh/internal/models"
	"github.com/forgekeep/nebula-mesh/internal/store"
)

// ownerDisableInterleavingStore commits an administrator's DisableOperator
// immediately before the delete mutation runs, which is the exact window
// between bearerAuth and the handler's mutating SQL.
type ownerDisableInterleavingStore struct {
	store.Store
	disable func(context.Context) error
}

func (r *ownerDisableInterleavingStore) DeleteHostForOperator(ctx context.Context, operatorID, hostID, reason string) (*models.Host, error) {
	if err := r.disable(ctx); err != nil {
		return nil, err
	}
	return r.Store.DeleteHostForOperator(ctx, operatorID, hostID, reason)
}

// SEC-TENANT-001: a DELETE that the owner was authorized for must not commit
// after DisableOperator. The store decides active ownership inside the delete
// transaction, so the stale request fails and leaves the host, its
// certificate blocklist entry and the published config version untouched.
func TestDeleteHost_SEC_TENANT_001_RejectsOwnerDisabledBeforeMutation(t *testing.T) {
	for _, mode := range []string{"stale", "fresh"} {
		t.Run(mode, func(t *testing.T) {
			srv, st := newTestServer(t)
			ownerKey, owner, ca := createOperatorWithCA(t, srv)
			ctx := t.Context()

			netID, hostID := seedNetworkAndHost(t, st, ca.ID, "owner-disable", "10.245.0.0/24", "10.245.0.20")
			require.NoError(t, st.UpdateHostStatus(ctx, hostID, models.HostStatusEnrolled))
			require.NoError(t, st.UpdateHostCert(ctx, hostID, "fp-owner-disable", time.Now().Add(time.Hour)))
			version, err := st.GetNetworkConfigVersion(ctx, netID)
			require.NoError(t, err)

			if mode == "stale" {
				srv.store = &ownerDisableInterleavingStore{
					Store:   st,
					disable: func(ctx context.Context) error { return st.DisableOperator(ctx, owner.ID) },
				}
			} else {
				// Negative control: disable before the request reaches
				// bearerAuth, so the key itself must be rejected.
				require.NoError(t, st.DisableOperator(ctx, owner.ID))
			}

			req := httptest.NewRequest(http.MethodDelete, "/api/v1/hosts/"+hostID, nil)
			req.Header.Set("Authorization", "Bearer "+ownerKey)
			rec := httptest.NewRecorder()
			srv.ServeHTTP(rec, req)

			want := http.StatusForbidden
			if mode == "fresh" {
				want = http.StatusUnauthorized
			}
			require.Equal(t, want, rec.Code)

			got, err := st.GetHost(ctx, hostID)
			require.NoError(t, err, "host must survive a rejected delete")
			require.Equal(t, models.HostStatusEnrolled, got.Status)

			var blocklisted bool
			require.NoError(t, st.DB().QueryRowContext(ctx,
				`SELECT EXISTS(SELECT 1 FROM blocklist WHERE fingerprint = ?)`, "fp-owner-disable").Scan(&blocklisted))
			require.False(t, blocklisted, "certificate must not be revoked")

			after, err := st.GetNetworkConfigVersion(ctx, netID)
			require.NoError(t, err)
			require.Equal(t, version, after, "config version must not be bumped")

			entries, err := st.ListAuditEntries(ctx, store.AuditFilter{Action: "host.delete", Limit: 10})
			require.NoError(t, err)
			require.Empty(t, entries, "a rejected delete must not be audited as a successful delete")
		})
	}
}
