package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/forgekeep/nebula-mesh/internal/models"
	"github.com/forgekeep/nebula-mesh/internal/store"
)

// deniedRenewalStore rejects every renewal save, standing in for a host edit
// that commits between signing and persistence.
type deniedRenewalStore struct{ store.Store }

func (deniedRenewalStore) SaveCertificateAndUpdateHostCert(context.Context, string, string, []byte, string, time.Time, time.Time, *models.CertificateIdentity) error {
	return store.ErrIssuanceNotAllowed
}

// TestPoll_SEC_PERSIST_001DeniedStaleRenewalAnswersWithRekey: when the save
// rejects the signed certificate, the poll must not deliver it and must carry
// the rekey the newer host state asks for.
func TestPoll_SEC_PERSIST_001DeniedStaleRenewalAnswersWithRekey(t *testing.T) {
	srv, st := newTestServer(t)
	identity := enrolledFixture(t, srv)
	ctx := t.Context()
	if _, err := st.DB().Exec(`UPDATE certificates SET not_after = ? WHERE host_id = ? AND is_current = 1`,
		time.Now().Add(time.Minute), identity.hostID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB().Exec(`UPDATE hosts SET pending_rekey = 1 WHERE id = ?`, identity.hostID); err != nil {
		t.Fatal(err)
	}
	srv.store = deniedRenewalStore{Store: st}
	defer func() { srv.store = st }()

	request := httptest.NewRequest(http.MethodGet, "/api/v1/agent/updates", nil)
	signPoll(t, request, identity)
	recorder := httptest.NewRecorder()
	srv.ServeHTTP(recorder, request)
	require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())
	var response agentUpdatesResponse
	require.NoError(t, json.NewDecoder(recorder.Body).Decode(&response))
	require.Nil(t, response.CertificatePEM)
	require.True(t, response.RekeyRequired)
	host, err := st.GetHost(ctx, identity.hostID)
	require.NoError(t, err)
	require.Equal(t, identity.fingerprint, host.CertFingerprint, "denied renewal must not change the fingerprint")
}
