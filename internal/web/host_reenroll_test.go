package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/forgekeep/nebula-mesh/internal/models"
	"github.com/forgekeep/nebula-mesh/internal/store"
)

// SEC-REPLAY-001, SEC-CREDENTIAL-001: authenticated, CSRF-protected replacement
// must invalidate the old token without disclosing the new one on later reads.
func TestHostReenroll(t *testing.T) {
	w, s := newSettingsWeb(t)
	ctx := t.Context()
	bob, _, id := twoTenants(t, w, s)
	csrf, cookies := getCSRFTokenFromCookies(t, w, "/ui/login", []*http.Cookie{bob})
	host, err := s.GetHost(ctx, id)
	require.NoError(t, err)
	host.Kind, host.Status = models.HostKindAgent, models.HostStatusEnrolled
	host.NebulaIPs, host.Groups = []string{"10.0.0.8"}, []string{"web"}
	require.NoError(t, s.UpdateHost(ctx, host))
	require.NoError(t, s.SetPendingRekey(ctx, id))
	require.NoError(t, s.SetNetworkConfig(ctx, host.NetworkID, "enrollment_token_ttl", "30s"))
	require.NoError(t, s.CreateTokenForHost(ctx, id, "old", time.Now().Add(time.Hour)))
	before, err := s.GetHost(ctx, id)
	require.NoError(t, err)

	path := "/ui/hosts/" + id
	request := func(method, url, header string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, url, nil)
		for _, c := range cookies {
			req.AddCookie(c)
		}
		req.Header.Set(csrfHeaderName, header)
		rec := httptest.NewRecorder()
		w.ServeHTTP(rec, req)
		return rec
	}
	button := `hx-post="` + path + `/reenroll"`
	require.Contains(t, request(http.MethodGet, path, "").Body.String(), button)
	require.Equal(t, http.StatusForbidden, request(http.MethodPost, path+"/reenroll", "").Code)
	_, err = s.GetEnrollmentToken(ctx, "old")
	require.NoError(t, err)

	rec := request(http.MethodPost, path+"/reenroll", csrf)
	require.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
	_, rest, found := strings.Cut(rec.Body.String(), `class="token-display">`)
	require.True(t, found)
	raw, instructions, _ := strings.Cut(rest, "<")
	require.True(t, strings.HasPrefix(raw, "nme_"))
	require.False(t, strings.Contains(request(http.MethodGet, path, "").Body.String(), raw))
	_, err = s.GetEnrollmentToken(ctx, "old")
	require.ErrorIs(t, err, store.ErrNotFound)
	issued, err := s.CreateRekeyTokenIfPending(ctx, before, "auto", time.Now().Add(time.Hour))
	require.NoError(t, err)
	require.False(t, issued)
	require.True(t, strings.Contains(instructions, "Automatic key rotation pauses"))
	token, err := s.ConsumeToken(ctx, raw)
	require.NoError(t, err)
	require.Equal(t, id, token.HostID)
	require.WithinDuration(t, time.Now().Add(30*time.Second), token.ExpiresAt, 5*time.Second)
	require.Contains(t, instructions, "before "+token.ExpiresAt.UTC().Format("2006-01-02 15:04:05 UTC")+".")
	_, err = s.ConsumeToken(ctx, raw)
	require.ErrorIs(t, err, store.ErrTokenUsed)
	after, err := s.GetHost(ctx, id)
	require.NoError(t, err)
	require.Equal(t, before, after)
	entries, err := s.ListAuditEntries(ctx, store.AuditFilter{Action: "host.reenroll.requested"})
	require.NoError(t, err)
	require.Len(t, entries, 1)
	require.Equal(t, "bob", entries[0].Actor)
	require.Equal(t, id, entries[0].Resource)
	require.Equal(t, "reenroll: "+host.Name, entries[0].Details)

	for _, tc := range []struct {
		kind   models.HostKind
		status models.HostStatus
	}{
		{models.HostKindMobile, models.HostStatusEnrolled},
		{models.HostKindAgent, models.HostStatusBlocked},
		{models.HostKindAgent, models.HostStatusImporting},
	} {
		host.Kind, host.Status = tc.kind, tc.status
		require.NoError(t, s.UpdateHost(ctx, host))
		require.NotContains(t, request(http.MethodGet, path, "").Body.String(), button)
		require.Equal(t, http.StatusConflict, request(http.MethodPost, path+"/reenroll", csrf).Code)
	}
}
