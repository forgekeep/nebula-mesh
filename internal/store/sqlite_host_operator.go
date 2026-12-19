package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/forgekeep/nebula-mesh/internal/models"
)

// ErrHostAccessDenied means the current operator cannot access a host.
var ErrHostAccessDenied = errors.New("host access denied")

// ErrHostImportInProgress means the mesh import owns the host's lifecycle.
var ErrHostImportInProgress = errors.New("host is managed by an active mesh import")

// BlockHostForOperator checks policy in the same transaction as revocation.
func (s *SQLiteStore) BlockHostForOperator(ctx context.Context, operatorID, hostID, reason string) (*models.Host, error) {
	return s.blockHostWithLoader(ctx, reason, func(tx *sql.Tx) (*models.Host, error) {
		h, err := s.loadHostForOperator(ctx, tx, operatorID, hostID)
		if err != nil {
			return nil, err
		}
		if h.Status == models.HostStatusImporting {
			return nil, ErrHostImportInProgress
		}
		return h, nil
	})
}

// DeleteHostForOperator checks policy in the same transaction as revocation
// and deletion, so an owner disabled after the handler's earlier lookups
// cannot commit the delete (SEC-TENANT-001). Returns the deleted host for
// audit and webhook payloads.
func (s *SQLiteStore) DeleteHostForOperator(ctx context.Context, operatorID, hostID, reason string) (*models.Host, error) {
	return s.deleteHostWithLoader(ctx, reason, func(tx *sql.Tx) (*models.Host, error) {
		h, err := s.loadHostForOperator(ctx, tx, operatorID, hostID)
		if err != nil {
			return nil, err
		}
		if h.Status == models.HostStatusImporting {
			return nil, ErrHostImportInProgress
		}
		return h, nil
	})
}

// UnblockHostForOperator checks policy in the same transaction as the state
// change, so an owner disabled after the handler's earlier lookups cannot
// reauthorize a blocked host (SEC-TENANT-001).
func (s *SQLiteStore) UnblockHostForOperator(ctx context.Context, operatorID, hostID string) (*models.Host, error) {
	return s.unblockHostWithLoader(ctx, func(tx *sql.Tx) (*models.Host, error) {
		h, err := s.loadHostForOperator(ctx, tx, operatorID, hostID)
		if err != nil {
			return nil, err
		}
		if h.Status == models.HostStatusImporting {
			return nil, ErrHostImportInProgress
		}
		return h, nil
	})
}

// GetHostForOperator reads the host and its addresses in the same snapshot
// as the active-operator and CA-ownership check.
func (s *SQLiteStore) GetHostForOperator(ctx context.Context, operatorID, hostID string) (*models.Host, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, fmt.Errorf("begin scoped host read: %w", err)
	}
	defer func() { _ = tx.Rollback() }() // read-only snapshot
	h, err := s.loadHostForOperator(ctx, tx, operatorID, hostID)
	if err != nil {
		return nil, err
	}
	h.NebulaIPs, err = queryHostAddresses(ctx, tx, h.ID)
	if err != nil {
		return nil, err
	}
	return h, nil
}

func (s *SQLiteStore) loadHostForOperator(ctx context.Context, tx *sql.Tx, operatorID, hostID string) (*models.Host, error) {
	if operatorID == "" {
		return nil, ErrHostAccessDenied
	}
	row := tx.QueryRowContext(ctx, `SELECT `+hostColumns+` FROM hosts
		WHERE id = ? AND EXISTS (
			SELECT 1 FROM operators o WHERE o.id = ? AND o.status = ?
			AND (o.role = ? OR (o.role = ? AND hosts.ca_id <> '' AND EXISTS (
				SELECT 1 FROM cas c WHERE c.id = hosts.ca_id AND c.owner_operator_id = o.id
			)))
		)`, hostID, operatorID, models.OperatorStatusActive, models.OperatorRoleAdmin, models.OperatorRoleUser)
	h, err := s.scanHost(row)
	if errors.Is(err, sql.ErrNoRows) {
		// Preserve the existing 403/404 distinction without reading foreign
		// host data into the application or leaving this transaction.
		var exists bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM hosts WHERE id = ?)`, hostID).Scan(&exists); err != nil {
			return nil, fmt.Errorf("check host existence: %w", err)
		}
		if exists {
			return nil, ErrHostAccessDenied
		}
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("load scoped host: %w", err)
	}
	return h, nil
}

// CreateReenrollmentTokenForOperator binds the operator, signing authority,
// token replacement and audit record to one snapshot (SEC-PERSIST-001).
func (s *SQLiteStore) CreateReenrollmentTokenForOperator(ctx context.Context, operatorID string, expected *models.Host, token string, expiresAt time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin host re-enrollment: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	host, err := s.loadHostForOperator(ctx, tx, operatorID, expected.ID)
	if err != nil {
		return err
	}
	if !host.CanReenroll() || host.NetworkID != expected.NetworkID || host.CAID != expected.CAID {
		return ErrIssuanceNotAllowed
	}
	var actor string
	var notBefore, notAfter time.Time
	err = tx.QueryRowContext(ctx, `SELECT actor.username, c.not_before, c.not_after FROM operators actor
		JOIN cas c ON c.id = ?
		JOIN operators owner ON owner.id = c.owner_operator_id
		WHERE actor.id = ? AND c.status = ? AND owner.status = ?`,
		host.CAID, operatorID, models.CAStatusActive, models.OperatorStatusActive).Scan(&actor, &notBefore, &notAfter)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrIssuanceNotAllowed
	}
	if err != nil {
		return fmt.Errorf("check re-enrollment authority: %w", err)
	}
	if now := time.Now(); now.Before(notBefore) || now.After(notAfter) {
		return ErrIssuanceNotAllowed
	}
	if err := s.replaceEnrollmentTokenInTx(ctx, tx, host.ID, token, expiresAt, false); err != nil {
		return err
	}
	if err := addAuditEntry(ctx, tx, actor, "host.reenroll.requested", host.ID, "reenroll: "+host.Name); err != nil {
		return err
	}
	return tx.Commit()
}
