package api

// These tests are intentionally minimal and focus on the trust bundle feature logic.
// Full end-to-end authentication testing is covered in integration tests.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/forgekeep/nebula-mesh/internal/keystore"
	"github.com/forgekeep/nebula-mesh/internal/models"
	"github.com/forgekeep/nebula-mesh/internal/pki"
	"github.com/forgekeep/nebula-mesh/internal/store"
)

func TestPoll_SEC_PERSIST_001DeliversSuccessorRevocations(t *testing.T) {
	srv, st := newTestServer(t)
	identity := enrolledFixture(t, srv)
	ctx := t.Context()
	peer, err := st.GetHost(ctx, identity.hostID)
	require.NoError(t, err)
	current, err := st.GetCA(ctx, peer.CAID)
	require.NoError(t, err)
	successor, err := pki.RotateAndStoreCA(ctx, st, srv.master, srv.logger, current)
	require.NoError(t, err)
	_, _, unrelated := createOperatorWithCA(t, srv)
	now := time.Now()
	for i, ca := range []*models.CA{current, successor, unrelated} {
		fingerprint := strings.Repeat(string(rune('a'+i)), 64)
		network := &models.Network{ID: ca.ID, Name: ca.ID, CAID: ca.ID, CIDRs: []string{"10.0.0.0/24"}, CreatedAt: now}
		require.NoError(t, st.CreateNetwork(ctx, network))
		host := &models.Host{ID: ca.ID, NetworkID: network.ID, CAID: ca.ID, Name: ca.ID,
			NebulaIPs: []string{"10.0.0.10"}, Role: models.HostRoleHost, Status: models.HostStatusEnrolled,
			CertFingerprint: fingerprint, CreatedAt: now, UpdatedAt: now}
		require.NoError(t, st.CreateHost(ctx, host))
		require.NoError(t, st.UpdateHost(ctx, host))
		if ca == successor {
			version, err := st.GetNetworkConfigVersion(ctx, peer.NetworkID)
			require.NoError(t, err)
			require.NoError(t, st.UpdateHostConfigVersion(ctx, peer.ID, version))
		}
		_, err := st.BlockHostAndAddToBlocklist(ctx, host.ID, "test revocation")
		require.NoError(t, err)
	}

	request := httptest.NewRequest(http.MethodGet, "/api/v1/agent/updates", nil)
	signPoll(t, request, identity)
	recorder := httptest.NewRecorder()
	srv.ServeHTTP(recorder, request)
	require.Equal(t, http.StatusOK, recorder.Code)
	var response agentUpdatesResponse
	require.NoError(t, json.NewDecoder(recorder.Body).Decode(&response))
	require.NotNil(t, response.CACertPEM)
	require.Contains(t, *response.CACertPEM, successor.CertPEM)
	want := []string{strings.Repeat("a", 64), strings.Repeat("b", 64)}
	require.Equal(t, want, response.Blocklist)
	require.NotNil(t, response.ConfigYAML, "successor revocation must invalidate the predecessor's current config")
	var config struct {
		PKI struct {
			Blocklist []string `yaml:"blocklist"`
		} `yaml:"pki"`
	}
	require.NoError(t, yaml.Unmarshal([]byte(*response.ConfigYAML), &config))
	require.Equal(t, want, config.PKI.Blocklist)

	t.Run("initial config before first poll", func(t *testing.T) {
		initial, err := srv.renderHostConfig(t.Context(), peer)
		require.NoError(t, err)
		require.NoError(t, yaml.Unmarshal(initial, &config))
		require.Equal(t, want, config.PKI.Blocklist)
	})
	t.Run("no successor trust when config version is unavailable", func(t *testing.T) {
		srv.store = unavailableRotationConfigVersion{Store: st}
		defer func() { srv.store = st }()
		request := httptest.NewRequest(http.MethodGet, "/api/v1/agent/updates", nil)
		signPoll(t, request, identity)
		recorder := httptest.NewRecorder()
		srv.ServeHTTP(recorder, request)
		require.Equal(t, http.StatusOK, recorder.Code)
		var response agentUpdatesResponse
		require.NoError(t, json.NewDecoder(recorder.Body).Decode(&response))
		require.Nil(t, response.CACertPEM)
	})
}

type unavailableRotationConfigVersion struct{ store.Store }

func (unavailableRotationConfigVersion) GetNetworkConfigVersion(context.Context, string) (int, error) {
	return 0, errors.New("fixture config version unavailable")
}

func TestPollRenewalWithSuccessorReturnsBothCARoots(t *testing.T) {
	srv, st := newTestServer(t)
	agentIdentity := enrolledFixture(t, srv)
	renewalNow := time.Now().Add(4 * time.Minute)
	srv.WithClock(func() time.Time { return renewalNow })
	ctx := context.Background()
	host, err := st.GetHostByFingerprint(ctx, agentIdentity.fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	currentCA, err := st.GetCA(ctx, host.CAID)
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	master, _ := keystore.NewMaster(bytes.Repeat([]byte{0x77}, keystore.MasterKeySize))
	successor, err := pki.RotateAndStoreCA(ctx, st, master, logger, currentCA)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB().Exec(`UPDATE certificates SET not_before = ?, not_after = ? WHERE host_id = ? AND is_current = 1`,
		renewalNow.Add(-time.Hour), renewalNow.Add(time.Minute), host.ID); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/agent/updates", nil)
	signPoll(t, request, agentIdentity)
	recorder := httptest.NewRecorder()
	srv.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("poll: %d %s", recorder.Code, recorder.Body.String())
	}
	var response agentUpdatesResponse
	if err := json.NewDecoder(recorder.Body).Decode(&response); err != nil {
		t.Fatal(err)
	}
	if response.CertificatePEM == nil || response.CACertPEM == nil || !response.HasUpdates {
		t.Fatalf("renewal response = %#v", response)
	}
	if !strings.Contains(*response.CACertPEM, currentCA.CertPEM) || !strings.Contains(*response.CACertPEM, successor.CertPEM) ||
		strings.Count(*response.CACertPEM, "-----BEGIN NEBULA CERTIFICATE") != 2 {
		t.Fatalf("CA bundle did not preserve both roots: %s", *response.CACertPEM)
	}
}

// TestTrustBundleLogic_FindsSuccessor verifies trust bundle creation logic.
// This test checks that when a CA has a successor, the trust bundle is created correctly.
func TestTrustBundleLogic_FindsSuccessor(t *testing.T) {
	srv, st := newTestServer(t)
	ctx := context.Background()

	// Get the default CA
	ca1, err := st.GetCA(ctx, srv.defaultCAID)
	if err != nil {
		t.Fatalf("get CA: %v", err)
	}

	// Create CA2 as successor of CA1
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	master, _ := keystore.NewMaster(bytes.Repeat([]byte{0x77}, keystore.MasterKeySize))

	ca2, err := pki.RotateAndStoreCA(ctx, st, master, logger, ca1)
	if err != nil {
		t.Fatalf("rotate CA: %v", err)
	}

	// Verify CA2 is successor of CA1
	if ca2.PredecessorID == nil || *ca2.PredecessorID != ca1.ID {
		t.Fatalf("CA2.PredecessorID = %v, want %s", ca2.PredecessorID, ca1.ID)
	}

	// Test: verify FindCAByPredecessor finds CA2
	found, err := st.FindCAByPredecessor(ctx, ca1.ID)
	if err != nil {
		t.Fatalf("FindCAByPredecessor: %v", err)
	}
	if found == nil {
		t.Fatal("FindCAByPredecessor returned nil, want CA2")
		return
	}
	if found.ID != ca2.ID {
		t.Errorf("FindCAByPredecessor returned ID=%q, want %q", found.ID, ca2.ID)
	}

	// Test: trust bundle format
	bundle := ca1.CertPEM + "\n" + ca2.CertPEM

	// Verify bundle has 2 certificates (Nebula format)
	beginCount := strings.Count(bundle, "-----BEGIN NEBULA CERTIFICATE")
	endCount := strings.Count(bundle, "-----END NEBULA CERTIFICATE")
	if beginCount != 2 || endCount != 2 {
		t.Errorf("bundle has %d BEGIN and %d END markers, want 2 each", beginCount, endCount)
	}

	// Verify both certs are present
	if !strings.Contains(bundle, ca1.CertPEM) {
		t.Error("bundle does not contain CA1 cert")
	}
	if !strings.Contains(bundle, ca2.CertPEM) {
		t.Error("bundle does not contain CA2 cert")
	}
}

// TestTrustBundleLogic_NoSuccessor verifies that when CA has no successor,
// FindCAByPredecessor returns ErrNotFound.
func TestTrustBundleLogic_NoSuccessor(t *testing.T) {
	srv, st := newTestServer(t)
	ctx := context.Background()

	// Get the default CA (which has no successor)
	ca, err := st.GetCA(ctx, srv.defaultCAID)
	if err != nil {
		t.Fatalf("get CA: %v", err)
	}

	// Test: FindCAByPredecessor returns ErrNotFound for CA without successor
	found, err := st.FindCAByPredecessor(ctx, ca.ID)
	if !errors.Is(err, store.ErrNotFound) {
		t.Errorf("FindCAByPredecessor err = %v, want ErrNotFound", err)
	}
	if found != nil {
		t.Errorf("FindCAByPredecessor returned CA=%+v, want nil", found)
	}
}
