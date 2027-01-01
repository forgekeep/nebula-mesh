package store

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/forgekeep/nebula-mesh/internal/models"
)

func createMigration038TestNetwork(t *testing.T, s *SQLiteStore, id, name, cidr string) *models.Network {
	t.Helper()
	network := &models.Network{
		ID:        id,
		Name:      name,
		CIDRs:     []string{cidr},
		CreatedAt: time.Now(),
	}
	require.NoError(t, s.CreateNetwork(t.Context(), network))
	return network
}

// SEC-PERSIST-001: upgrading must advance the network config version once for
// networks with an existing managed standalone relay that has a configured
// endpoint, while leaving unrelated networks, host versions and pending
// acknowledgement state untouched.
func TestMigration038_SEC_PERSIST_001RedeliversStandaloneRelayConfig(t *testing.T) {
	s := newTestStore(t)
	ctx := t.Context()
	affected := createTestNetwork(t, s)
	ordinaryNetwork := createMigration038TestNetwork(t, s, "net-ordinary", "ordinary-network", "192.168.101.0/24")
	combinedNetwork := createMigration038TestNetwork(t, s, "net-combined", "combined-network", "192.168.102.0/24")
	incompleteNetwork := createMigration038TestNetwork(t, s, "net-incomplete", "incomplete-network", "192.168.103.0/24")
	emptyNetwork := createMigration038TestNetwork(t, s, "net-empty", "empty-network", "192.168.104.0/24")

	const (
		affectedVersion   = 41
		ordinaryVersion   = 57
		combinedVersion   = 63
		incompleteVersion = 71
		emptyVersion      = 5
	)
	for id, version := range map[string]int{
		affected.ID:          affectedVersion,
		ordinaryNetwork.ID:   ordinaryVersion,
		combinedNetwork.ID:   combinedVersion,
		incompleteNetwork.ID: incompleteVersion,
		emptyNetwork.ID:      emptyVersion,
	} {
		mustExec(t, s.db, `UPDATE networks SET config_version = ? WHERE id = ?`, version, id)
	}

	hosts := []struct {
		networkID  string
		id         string
		role       string
		kind       string
		lighthouse bool
		relay      bool
		publicIP   any
		listenPort int
		version    int
	}{
		{affected.ID, "relay-acked", "relay", "agent", false, true, "203.0.113.50", 4242, affectedVersion},
		{affected.ID, "relay-pending", "relay", "agent", false, true, "203.0.113.52", 4242, affectedVersion - 1},
		{affected.ID, "ordinary-affected", "host", "agent", false, false, "203.0.113.60", 4242, affectedVersion},
		{ordinaryNetwork.ID, "ordinary", "host", "agent", false, false, "203.0.113.61", 4242, ordinaryVersion},
		{combinedNetwork.ID, "lighthouse-relay", "lighthouse+relay", "agent", true, true, "203.0.113.62", 4242, combinedVersion},
		{incompleteNetwork.ID, "relay-no-public-ip", "relay", "agent", false, true, "", 4242, incompleteVersion},
		{incompleteNetwork.ID, "relay-null-public-ip", "relay", "agent", false, true, nil, 4242, incompleteVersion},
		{incompleteNetwork.ID, "relay-no-port", "relay", "agent", false, true, "203.0.113.63", 0, incompleteVersion},
		{incompleteNetwork.ID, "mobile-relay", "relay", "mobile", false, true, "203.0.113.64", 4242, incompleteVersion},
	}
	for _, h := range hosts {
		mustExec(t, s.db, `INSERT INTO hosts (id, network_id, name, groups_json, role, is_lighthouse, is_relay, public_ip, listen_port, status, kind, config_version, created_at, updated_at)
			VALUES (?, ?, ?, '[]', ?, ?, ?, ?, ?, 'enrolled', ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)`,
			h.id, h.networkID, h.id, h.role, h.lighthouse, h.relay, h.publicIP, h.listenPort, h.kind, h.version)
	}
	for hostID, pending := range map[string]int{
		"relay-acked":   0,
		"relay-pending": affectedVersion,
	} {
		mustExec(t, s.db, `INSERT INTO host_agent_profiles (host_id, nebula_config_path, nebula_ca_path, nebula_cert_path, nebula_key_path, config_ack_v1, pending_config_version, created_at, updated_at)
			VALUES (?, '/etc/nebula/config.yml', '/etc/nebula/ca.crt', '/etc/nebula/host.crt', '/etc/nebula/host.key', 1, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)`,
			hostID, pending)
	}

	mustExec(t, s.db, `DELETE FROM schema_migrations WHERE name = ?`, "038_redeliver_relay_config.up.sql")
	require.NoError(t, s.Migrate(ctx))

	wantNetworkVersions := map[string]int{
		affected.ID:          affectedVersion + 1,
		ordinaryNetwork.ID:   ordinaryVersion,
		combinedNetwork.ID:   combinedVersion,
		incompleteNetwork.ID: incompleteVersion,
		emptyNetwork.ID:      emptyVersion,
	}
	for id, want := range wantNetworkVersions {
		got, err := s.GetNetworkConfigVersion(ctx, id)
		require.NoError(t, err)
		require.Equal(t, want, got, "network %s config version after migration", id)
	}

	for _, h := range hosts {
		got, err := s.GetHostConfigVersion(ctx, h.id)
		require.NoError(t, err)
		require.Equal(t, h.version, got, "host %s config version must not be reset", h.id)
	}

	for hostID, wantPending := range map[string]int{"relay-acked": 0, "relay-pending": affectedVersion} {
		profile, err := s.GetHostAgentProfile(ctx, hostID)
		require.NoError(t, err)
		require.True(t, profile.ConfigAckV1)
		require.Equal(t, wantPending, profile.PendingConfigVersion, "pending ack bookkeeping for %s", hostID)
	}

	// Repeated startup must not advance the network again, and a later
	// acknowledgement must not be reset by another migration pass.
	require.NoError(t, s.Migrate(ctx))
	for id, want := range wantNetworkVersions {
		got, err := s.GetNetworkConfigVersion(ctx, id)
		require.NoError(t, err)
		require.Equal(t, want, got, "network %s config version after repeated migrate", id)
	}
	require.NoError(t, s.UpdateHostConfigVersion(ctx, "relay-acked", affectedVersion+1))
	require.NoError(t, s.Migrate(ctx))
	got, err := s.GetHostConfigVersion(ctx, "relay-acked")
	require.NoError(t, err)
	require.Equal(t, affectedVersion+1, got)
	var applied int
	require.NoError(t, s.db.QueryRow(`SELECT COUNT(*) FROM schema_migrations WHERE name = ?`, "038_redeliver_relay_config.up.sql").Scan(&applied))
	require.Equal(t, 1, applied)
}

func TestMigration038_SEC_PERSIST_001LatePreUpgradeAckDoesNotSatisfyCurrentNetworkGeneration(t *testing.T) {
	s := newTestStore(t)
	ctx := t.Context()
	network := createTestNetwork(t, s)
	const oldVersion = 41
	mustExec(t, s.db, `UPDATE networks SET config_version = ? WHERE id = ?`, oldVersion, network.ID)
	mustExec(t, s.db, `INSERT INTO hosts (id, network_id, name, groups_json, role, is_lighthouse, is_relay, public_ip, listen_port, status, kind, config_version, created_at, updated_at)
		VALUES ('relay', ?, 'relay', '[]', 'relay', 0, 1, '203.0.113.50', 4242, 'enrolled', 'agent', ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)`,
		network.ID, oldVersion-1)
	mustExec(t, s.db, `INSERT INTO host_agent_profiles (host_id, nebula_config_path, nebula_ca_path, nebula_cert_path, nebula_key_path, config_ack_v1, pending_config_version, created_at, updated_at)
		VALUES ('relay', '/etc/nebula/config.yml', '/etc/nebula/ca.crt', '/etc/nebula/host.crt', '/etc/nebula/host.key', 1, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)`,
		oldVersion)

	mustExec(t, s.db, `DELETE FROM schema_migrations WHERE name = ?`, "038_redeliver_relay_config.up.sql")
	require.NoError(t, s.Migrate(ctx))

	networkVersion, err := s.GetNetworkConfigVersion(ctx, network.ID)
	require.NoError(t, err)
	require.Equal(t, oldVersion+1, networkVersion, "migration must create a distinct delivery version")

	// The ACK for the already-delivered pre-upgrade generation arrives late.
	require.NoError(t, s.AcknowledgeHostConfigVersion(ctx, "relay", oldVersion))
	applied, err := s.GetHostConfigVersion(ctx, "relay")
	require.NoError(t, err)
	require.Equal(t, oldVersion, applied)
	require.Less(t, applied, networkVersion, "late pre-upgrade ACK must not satisfy the current network generation")
	profile, err := s.GetHostAgentProfile(ctx, "relay")
	require.NoError(t, err)
	require.Zero(t, profile.PendingConfigVersion)

	delivery, err := s.GetHostConfigDelivery(ctx, "relay")
	require.NoError(t, err)
	require.Equal(t, applied, delivery.HostVersion)
	require.Equal(t, networkVersion, delivery.NetworkVersion)
	require.NotEqual(t, delivery.HostVersion, delivery.NetworkVersion, "the relay still needs the new config")
}

func TestMigration038DownDoesNotDiscardLaterConfigVersion(t *testing.T) {
	s := newTestStore(t)
	ctx := t.Context()
	network := createTestNetwork(t, s)
	mustExec(t, s.db, `UPDATE networks SET config_version = 41 WHERE id = ?`, network.ID)
	mustExec(t, s.db, `INSERT INTO hosts (id, network_id, name, role, is_lighthouse, is_relay, public_ip, listen_port, status, kind, config_version, created_at, updated_at)
		VALUES ('relay', ?, 'relay', 'relay', 0, 1, '203.0.113.50', 4242, 'enrolled', 'agent', 41, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)`, network.ID)

	mustExec(t, s.db, `DELETE FROM schema_migrations WHERE name = ?`, "038_redeliver_relay_config.up.sql")
	require.NoError(t, s.Migrate(ctx))
	got, err := s.GetNetworkConfigVersion(ctx, network.ID)
	require.NoError(t, err)
	require.Equal(t, 42, got)
	got, err = s.GetHostConfigVersion(ctx, "relay")
	require.NoError(t, err)
	require.Equal(t, 41, got)

	require.NoError(t, s.BumpNetworkConfigVersion(ctx, network.ID))
	require.NoError(t, s.UpdateHostConfigVersion(ctx, "relay", 43))
	require.NoError(t, execMigrationFile(s.db, "038_redeliver_relay_config.down.sql"))
	got, err = s.GetNetworkConfigVersion(ctx, network.ID)
	require.NoError(t, err)
	require.Equal(t, 43, got, "down migration must not decrement a later network config version")
	got, err = s.GetHostConfigVersion(ctx, "relay")
	require.NoError(t, err)
	require.Equal(t, 43, got, "down migration must not restore or decrement a later acknowledgement")
}
