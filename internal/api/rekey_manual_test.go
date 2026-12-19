package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestRekeyOnRenewalAfterRecoveryExpiry(t *testing.T) {
	srv, st := newTestServer(t)
	agent := enrolledFixture(t, srv)
	ctx := t.Context()
	info, err := st.GetCertificateInfo(ctx, agent.hostID)
	require.NoError(t, err)
	now := info.NotAfter.Add(-24 * time.Hour).Truncate(time.Second)
	srv.WithClock(func() time.Time { return now })
	require.NoError(t, st.SetPendingRekey(ctx, agent.hostID))
	require.NoError(t, st.CreateTokenForHost(ctx, agent.hostID, "expired", time.Now().Add(-time.Minute)))
	req := httptest.NewRequest(http.MethodGet, "/api/v1/agent/updates", nil)
	signPoll(t, req, agent, withTimestamp(now.UTC().Format(time.RFC3339)))
	rec := serve(srv, req)
	require.Equal(t, http.StatusOK, rec.Code)
	var poll agentUpdatesResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &poll))
	require.NotNil(t, poll.CertificatePEM)
	require.True(t, poll.RekeyRequired)
	require.NotEmpty(t, openRekeyToken(t, poll, agent))
}

func TestRekeyAfterRecoveryExpiry(t *testing.T) {
	srv, st := newTestServer(t)
	agent := enrolledFixture(t, srv)
	ctx := t.Context()
	host, err := st.GetHostByFingerprint(ctx, agent.fingerprint)
	require.NoError(t, err)
	require.NoError(t, st.SetPendingRekey(ctx, host.ID))
	require.NoError(t, st.CreateTokenForHost(ctx, host.ID, "expired", time.Now().Add(-time.Minute)))
	first := openRekeyToken(t, pollForRekey(t, srv, agent), agent)
	second := openRekeyToken(t, pollForRekey(t, srv, agent), agent)
	require.NotEqual(t, first, second)
	require.Equal(t, http.StatusOK, enrollWithToken(t, srv, second).Code)
	require.NoError(t, st.SetPendingRekey(ctx, host.ID))
	issued, err := st.CreateRekeyTokenIfPending(ctx, host, "stale", time.Now().Add(time.Hour))
	require.NoError(t, err)
	require.False(t, issued)
	current, err := st.GetHost(ctx, host.ID)
	require.NoError(t, err)
	issued, err = st.CreateRekeyTokenIfPending(ctx, current, "current", time.Now().Add(time.Hour))
	require.NoError(t, err)
	require.True(t, issued)
}

// SEC-REKEY-001, SEC-REPLAY-001: only the operator can replace a live recovery token.
func TestRekeyManualRecovery(t *testing.T) {
	for _, order := range []string{"manual first", "poll first"} {
		t.Run(order, func(t *testing.T) {
			srv, st := newTestServer(t)
			agent := enrolledFixture(t, srv)
			host, err := st.GetHostByFingerprint(t.Context(), agent.fingerprint)
			require.NoError(t, err)
			path := "/api/v1/hosts/" + host.ID
			req := httptest.NewRequest(http.MethodPatch, path, bytes.NewBufferString(`{"nebula_ips":["192.168.100.99"]}`))
			authRequest(req)
			rec := httptest.NewRecorder()
			srv.ServeHTTP(rec, req)
			require.Equal(t, http.StatusOK, rec.Code)
			var automatic string
			if order == "poll first" {
				automatic = openRekeyToken(t, pollForRekey(t, srv, agent), agent)
			}
			req = httptest.NewRequest(http.MethodPost, path+"/reenroll", nil)
			authRequest(req)
			rec = httptest.NewRecorder()
			srv.ServeHTTP(rec, req)
			require.Equal(t, http.StatusCreated, rec.Code)
			var manual regenerateEnrollmentTokenResponse
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &manual))
			require.NotEmpty(t, manual.Token)
			require.Contains(t, rec.Body.String(), "Automatic key rotation pauses")
			if automatic != "" {
				require.NotEqual(t, http.StatusOK, enrollWithToken(t, srv, automatic).Code)
			}
			for range 2 {
				poll := pollForRekey(t, srv, agent)
				require.False(t, poll.RekeyRequired, "poll replaced manual recovery")
				require.Empty(t, poll.EnrollmentTokenEncrypted)
				require.Empty(t, poll.EnrollmentToken)
			}
			before, err := st.GetHost(t.Context(), host.ID)
			require.NoError(t, err)
			require.True(t, before.PendingRekey)
			require.Equal(t, http.StatusOK, enrollWithToken(t, srv, manual.Token).Code)
			require.NotEqual(t, http.StatusOK, enrollWithToken(t, srv, manual.Token).Code)
			after, err := st.GetHost(t.Context(), host.ID)
			require.NoError(t, err)
			require.False(t, after.PendingRekey)
		})
	}
}
