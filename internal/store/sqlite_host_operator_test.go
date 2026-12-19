package store

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/forgekeep/nebula-mesh/internal/models"
)

// SEC-TENANT-001: an operator read uses the host's CA and the durable actor
// status, including for the otherwise unrestricted admin role.
func TestGetHostForOperatorUsesCurrentHostScope(t *testing.T) {
	s, owner, other, admin, h := seedHostOperatorScope(t)
	ctx := t.Context()
	got, err := s.GetHostForOperator(ctx, owner, h.ID)
	require.NoError(t, err)
	require.Equal(t, h.Name, got.Name)
	require.Equal(t, h.NebulaIPs, got.NebulaIPs)
	got, err = s.GetHostForOperator(ctx, admin, h.ID)
	require.NoError(t, err)
	require.Equal(t, h.ID, got.ID)
	for _, denied := range []string{"", "unknown-operator", other} {
		got, err := s.GetHostForOperator(ctx, denied, h.ID)
		require.ErrorIs(t, err, ErrHostAccessDenied)
		require.Nil(t, got)
	}
	require.NoError(t, s.DisableOperator(ctx, owner))
	got, err = s.GetHostForOperator(ctx, owner, h.ID)
	require.ErrorIs(t, err, ErrHostAccessDenied)
	require.Nil(t, got)
	got, err = s.GetHostForOperator(ctx, admin, "missing-host")
	require.ErrorIs(t, err, ErrNotFound)
	require.Nil(t, got)
	require.NoError(t, s.DisableOperator(ctx, admin))
	got, err = s.GetHostForOperator(ctx, admin, h.ID)
	require.ErrorIs(t, err, ErrHostAccessDenied)
	require.Nil(t, got)
}

// SEC-TENANT-001: denied blocks leave both the host and its published
// certificate policy untouched; the active owner or admin can still block.
func TestBlockHostForOperatorUsesCurrentHostScope(t *testing.T) {
	for _, role := range []string{"owner", "admin"} {
		t.Run(role, func(t *testing.T) {
			s, owner, other, admin, h := seedHostOperatorScope(t)
			ctx := t.Context()
			version, err := s.GetNetworkConfigVersion(ctx, h.NetworkID)
			require.NoError(t, err)
			for _, denied := range []string{"", "unknown-operator", other} {
				got, err := s.BlockHostForOperator(ctx, denied, h.ID, "fixture block")
				require.ErrorIs(t, err, ErrHostAccessDenied)
				require.Nil(t, got)
			}
			if role == "admin" {
				require.NoError(t, s.DisableOperator(ctx, owner))
				got, err := s.BlockHostForOperator(ctx, owner, h.ID, "fixture block")
				require.ErrorIs(t, err, ErrHostAccessDenied)
				require.Nil(t, got)
				owner = admin
			}
			unchanged, err := s.GetHost(ctx, h.ID)
			require.NoError(t, err)
			require.Equal(t, models.HostStatusEnrolled, unchanged.Status)
			current, err := s.GetNetworkConfigVersion(ctx, h.NetworkID)
			require.NoError(t, err)
			require.Equal(t, version, current)
			var revoked bool
			require.NoError(t, s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM blocklist WHERE fingerprint = ?)`, h.CertFingerprint).Scan(&revoked))
			require.False(t, revoked)
			got, err := s.BlockHostForOperator(ctx, owner, h.ID, "fixture block")
			require.NoError(t, err)
			require.Equal(t, models.HostStatusBlocked, got.Status)
			current, err = s.GetNetworkConfigVersion(ctx, h.NetworkID)
			require.NoError(t, err)
			require.Equal(t, version+1, current)
			require.NoError(t, s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM blocklist WHERE fingerprint = ?)`, h.CertFingerprint).Scan(&revoked))
			require.True(t, revoked)
		})
	}
}

// SEC-TENANT-001: the operator-scoped delete authorizes inside the mutation
// transaction. A denied delete leaves the host, its certificate policy and the
// published config version untouched; the active owner or admin can delete.
func TestDeleteHostForOperatorUsesCurrentHostScope(t *testing.T) {
	for _, role := range []string{"owner", "admin"} {
		t.Run(role, func(t *testing.T) {
			s, owner, other, admin, h := seedHostOperatorScope(t)
			ctx := t.Context()
			version, err := s.GetNetworkConfigVersion(ctx, h.NetworkID)
			require.NoError(t, err)
			for _, denied := range []string{"", "unknown-operator", other} {
				got, err := s.DeleteHostForOperator(ctx, denied, h.ID, "fixture delete")
				require.ErrorIs(t, err, ErrHostAccessDenied)
				require.Nil(t, got)
			}
			if role == "admin" {
				require.NoError(t, s.DisableOperator(ctx, owner))
				got, err := s.DeleteHostForOperator(ctx, owner, h.ID, "fixture delete")
				require.ErrorIs(t, err, ErrHostAccessDenied)
				require.Nil(t, got)
				owner = admin
			}
			_, err = s.GetHost(ctx, h.ID)
			require.NoError(t, err, "denied delete must keep the host")
			current, err := s.GetNetworkConfigVersion(ctx, h.NetworkID)
			require.NoError(t, err)
			require.Equal(t, version, current)
			var revoked bool
			require.NoError(t, s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM blocklist WHERE fingerprint = ?)`, h.CertFingerprint).Scan(&revoked))
			require.False(t, revoked)

			deleted, err := s.DeleteHostForOperator(ctx, owner, h.ID, "fixture delete")
			require.NoError(t, err)
			require.Equal(t, h.ID, deleted.ID)
			_, err = s.GetHost(ctx, h.ID)
			require.ErrorIs(t, err, ErrNotFound)
			require.NoError(t, s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM blocklist WHERE fingerprint = ?)`, h.CertFingerprint).Scan(&revoked))
			require.True(t, revoked)
		})
	}
}

// SEC-TENANT-001: an active mesh import owns the host lifecycle, so the
// operator-scoped delete refuses to remove the host.
func TestDeleteHostForOperatorRefusesImportingHost(t *testing.T) {
	s, owner, _, _, h := seedHostOperatorScope(t)
	require.NoError(t, s.UpdateHostStatus(t.Context(), h.ID, models.HostStatusImporting))
	deleted, err := s.DeleteHostForOperator(t.Context(), owner, h.ID, "fixture delete")
	require.ErrorIs(t, err, ErrHostImportInProgress)
	require.Nil(t, deleted)
	_, err = s.GetHost(t.Context(), h.ID)
	require.NoError(t, err)
}

// SEC-TENANT-001: the operator-scoped unblock authorizes inside the state
// change transaction. A denied unblock leaves the host blocked; the active
// owner or admin can reauthorize it.
func TestUnblockHostForOperatorUsesCurrentHostScope(t *testing.T) {
	for _, role := range []string{"owner", "admin"} {
		t.Run(role, func(t *testing.T) {
			s, owner, other, admin, h := seedHostOperatorScope(t)
			ctx := t.Context()
			blocked, err := s.BlockHostForOperator(ctx, owner, h.ID, "fixture block")
			require.NoError(t, err)
			require.Equal(t, models.HostStatusBlocked, blocked.Status)
			for _, denied := range []string{"", "unknown-operator", other} {
				got, err := s.UnblockHostForOperator(ctx, denied, h.ID)
				require.ErrorIs(t, err, ErrHostAccessDenied)
				require.Nil(t, got)
			}
			if role == "admin" {
				require.NoError(t, s.DisableOperator(ctx, owner))
				got, err := s.UnblockHostForOperator(ctx, owner, h.ID)
				require.ErrorIs(t, err, ErrHostAccessDenied)
				require.Nil(t, got)
				owner = admin
			}
			unchanged, err := s.GetHost(ctx, h.ID)
			require.NoError(t, err)
			require.Equal(t, models.HostStatusBlocked, unchanged.Status)

			unblocked, err := s.UnblockHostForOperator(ctx, owner, h.ID)
			require.NoError(t, err)
			require.Equal(t, models.HostStatusPending, unblocked.Status)
			after, err := s.GetHost(ctx, h.ID)
			require.NoError(t, err)
			require.Equal(t, models.HostStatusPending, after.Status)
		})
	}
}

// SEC-TENANT-001: an active mesh import owns the host lifecycle, so the
// operator-scoped unblock refuses it.
func TestUnblockHostForOperatorRefusesImportingHost(t *testing.T) {
	s, owner, _, _, h := seedHostOperatorScope(t)
	require.NoError(t, s.UpdateHostStatus(t.Context(), h.ID, models.HostStatusImporting))
	unblocked, err := s.UnblockHostForOperator(t.Context(), owner, h.ID)
	require.ErrorIs(t, err, ErrHostImportInProgress)
	require.Nil(t, unblocked)
}

func seedHostOperatorScope(t *testing.T) (s *SQLiteStore, owner, other, admin string, h *models.Host) {
	t.Helper()
	fixture := newCAScopedVersionFixture(t)
	s, h = fixture.store, fixture.host
	ca, err := s.GetCA(t.Context(), h.CAID)
	require.NoError(t, err)
	for _, op := range []models.Operator{
		{ID: "other-host-operator", Role: models.OperatorRoleUser},
		{ID: "admin-host-operator", Role: models.OperatorRoleAdmin},
	} {
		op.Username = op.ID
		op.PasswordHash = "unused-fixture-hash"
		op.Status = models.OperatorStatusActive
		op.AuthProvider = models.OperatorAuthLocal
		op.CreatedAt, op.UpdatedAt = time.Now(), time.Now()
		require.NoError(t, s.CreateOperator(t.Context(), &op))
	}
	return s, ca.OwnerOperatorID, "other-host-operator", "admin-host-operator", h
}

// SEC-PERSIST-001, SEC-TENANT-001: changes after rendering the host detail
// and failed audit writes cannot leave a replacement credential behind.
func TestReenrollmentTokenForOperatorRejectsStaleAuthority(t *testing.T) {
	for _, reason := range []string{"foreign", "disabled actor", "disabled owner", "blocked", "retired CA", "expired CA", "future CA", "audit failure"} {
		t.Run(reason, func(t *testing.T) {
			s, owner, other, admin, h := seedHostOperatorScope(t)
			ctx := t.Context()
			now := time.Now()
			expires := now.Add(time.Hour)
			// The shared import fixture uses a fixed CA validity window.
			notBefore, notAfter := now.Add(-time.Hour), now.Add(time.Hour)
			require.NoError(t, s.CreateTokenForHost(ctx, h.ID, "old", expires))
			actor := admin
			want := ErrIssuanceNotAllowed
			switch reason {
			case "foreign":
				actor, want = other, ErrHostAccessDenied
			case "disabled actor":
				require.NoError(t, s.DisableOperator(ctx, actor))
				want = ErrHostAccessDenied
			case "disabled owner":
				require.NoError(t, s.DisableOperator(ctx, owner))
			case "blocked":
				require.NoError(t, s.UpdateHostStatus(ctx, h.ID, models.HostStatusBlocked))
			case "retired CA":
				require.NoError(t, s.UpdateCAStatus(ctx, h.CAID, models.CAStatusRetired))
			case "expired CA":
				notAfter = now.Add(-time.Minute)
			case "future CA":
				notBefore = now.Add(time.Minute)
			case "audit failure":
				_, err := s.db.ExecContext(ctx, `CREATE TRIGGER reject_audit BEFORE INSERT ON audit_log
					BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END`)
				require.NoError(t, err)
			}
			_, err := s.db.ExecContext(ctx, `UPDATE cas SET not_before = ?, not_after = ? WHERE id = ?`, notBefore, notAfter, h.CAID)
			require.NoError(t, err)
			err = s.CreateReenrollmentTokenForOperator(ctx, actor, h, "replacement", expires)
			if reason == "audit failure" {
				require.ErrorContains(t, err, "audit unavailable")
			} else {
				require.ErrorIs(t, err, want)
			}
			_, err = s.GetEnrollmentToken(ctx, "old")
			require.NoError(t, err)
			_, err = s.GetEnrollmentToken(ctx, "replacement")
			require.ErrorIs(t, err, ErrNotFound)
			entries, err := s.ListAuditEntries(ctx, AuditFilter{Action: "host.reenroll.requested"})
			require.NoError(t, err)
			require.Empty(t, entries)
		})
	}
}
