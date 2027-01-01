package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"

	"github.com/slackhq/nebula/cert"

	"github.com/forgekeep/nebula-mesh/internal/bootstraptoken"
	"github.com/forgekeep/nebula-mesh/internal/configgen"
	"github.com/forgekeep/nebula-mesh/internal/configinput"
	"github.com/forgekeep/nebula-mesh/internal/models"
	"github.com/forgekeep/nebula-mesh/internal/pki"
	"github.com/forgekeep/nebula-mesh/internal/store"
	"github.com/forgekeep/nebula-mesh/internal/webhook"
)

type enrollRequest struct {
	Token         string              `json:"token"`
	PublicKeyPEM  string              `json:"public_key_pem"`
	SigningPubPEM string              `json:"signing_public_key_pem"`
	Profile       models.AgentProfile `json:"profile,omitempty"`
}

type enrollResponse struct {
	CertificatePEM   string `json:"certificate_pem"`
	CACertificatePEM string `json:"ca_certificate_pem"`
	ConfigYAML       string `json:"config_yaml"`
	ConfigVersion    int    `json:"config_version,omitempty"`
}

func (s *Server) handleEnroll(w http.ResponseWriter, r *http.Request) {
	var req enrollRequest
	if err := decodeJSONStrict(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if req.Token == "" || req.PublicKeyPEM == "" {
		writeError(w, http.StatusBadRequest, "token and public_key_pem are required")
		return
	}
	if err := bootstraptoken.ValidatePurpose(req.Token, bootstraptoken.PurposeEnrollment, true); err != nil {
		s.metrics.recordEnrollment(resultDenied)
		writeError(w, http.StatusUnauthorized, "invalid enrollment token purpose")
		return
	}
	if _, err := decodeSigningPublicKeyPEM(req.SigningPubPEM); err != nil {
		s.metrics.recordEnrollment(resultDenied)
		writeError(w, http.StatusBadRequest, "signing_public_key_pem is required and must be Ed25519")
		return
	}
	profile, err := req.Profile.WithDefaults()
	if err != nil {
		s.metrics.recordEnrollment(resultDenied)
		writeError(w, http.StatusBadRequest, "invalid agent profile")
		return
	}

	// Resolve + validate the token (one-time use, expiry) WITHOUT consuming it
	// yet. The single-use consume happens atomically with the cert save in
	// ConsumeTokenAndEnrollHost below, so a failure mid-enrollment does not burn
	// the token (#8c enrollment-token rollback atomicity).
	tok, err := s.store.GetEnrollmentToken(r.Context(), req.Token)
	if errors.Is(err, store.ErrNotFound) {
		s.metrics.recordEnrollment(resultDenied)
		writeError(w, http.StatusUnauthorized, "invalid enrollment token")
		return
	}
	if errors.Is(err, store.ErrTokenUsed) {
		s.metrics.recordEnrollment(resultDenied)
		writeError(w, http.StatusConflict, "enrollment token already used")
		return
	}
	if errors.Is(err, store.ErrTokenExpired) {
		s.metrics.recordEnrollment(resultDenied)
		writeError(w, http.StatusGone, "enrollment token expired")
		return
	}
	if err != nil {
		s.metrics.recordEnrollment(resultError)
		s.logger.Error("consume token", "error", err)
		writeError(w, http.StatusInternalServerError, "enrollment failed")
		return
	}

	// Get host
	host, err := s.store.GetHost(r.Context(), tok.HostID)
	if errors.Is(err, store.ErrNotFound) {
		s.metrics.recordEnrollment(resultError)
		writeError(w, http.StatusInternalServerError, "host not found")
		return
	}
	if err != nil {
		s.metrics.recordEnrollment(resultError)
		s.logger.Error("get host for enrollment", "error", err)
		writeError(w, http.StatusInternalServerError, "enrollment failed")
		return
	}
	// Keep an application-owned snapshot of every certificate-bound field. The
	// store compares it with the durable row in the consume transaction after
	// signing, so a concurrent PATCH cannot make this certificate settle a
	// newer host identity.
	signedIdentity := models.CertificateIdentityFromHost(host)

	// Durable revocation (GHSA-339v-266x-79xr): refuse to (re-)issue a cert for
	// a blocked host or one whose owning operator is disabled. This closes the
	// re-enroll bypass, where a fresh fingerprint would otherwise sidestep the
	// fingerprint-keyed blocklist that is only consulted at poll time.
	if err := s.checkIssuanceAllowed(r.Context(), host); err != nil {
		switch {
		case errors.Is(err, errHostBlocked), errors.Is(err, errOperatorDisabled), errors.Is(err, store.ErrCARetired):
			s.metrics.recordEnrollment(resultDenied)
			s.logger.Warn("enrollment denied", "host", host.ID, "reason", err.Error())
			writeError(w, http.StatusForbidden, "enrollment denied: "+err.Error())
		default:
			s.metrics.recordEnrollment(resultError)
			s.logger.Error("issuance check", "error", err, "host", host.ID)
			writeError(w, http.StatusInternalServerError, "enrollment failed")
		}
		return
	}

	// Get network
	network, err := s.store.GetNetwork(r.Context(), host.NetworkID)
	if errors.Is(err, store.ErrNotFound) {
		s.metrics.recordEnrollment(resultError)
		writeError(w, http.StatusInternalServerError, "network not found")
		return
	}
	if err != nil {
		s.metrics.recordEnrollment(resultError)
		s.logger.Error("get network for enrollment", "error", err)
		writeError(w, http.StatusInternalServerError, "enrollment failed")
		return
	}

	// The rendered config comes after the token is consumed. A policy that
	// cannot be rendered is refused here, so that the same token works once the
	// operator corrects it.
	if _, _, err := configinput.NetworkFirewall(r.Context(), s.store, network.ID); err != nil {
		s.metrics.recordEnrollment(resultError)
		s.logger.Error("render network firewall for enrollment", "network", network.ID, "host", host.ID, "error", err)
		if errors.Is(err, configgen.ErrFirewallPolicy) {
			writeError(w, http.StatusConflict, "enrollment refused: "+err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "enrollment failed")
		return
	}

	// Parse public key from PEM
	pubKey, _, _, err := cert.UnmarshalPublicKeyFromPEM([]byte(req.PublicKeyPEM))
	if err != nil {
		s.metrics.recordEnrollment(resultDenied)
		writeError(w, http.StatusBadRequest, "invalid public key PEM")
		return
	}

	prefixes, err := buildHostPrefixes(network, host.NebulaIPs)
	if err != nil {
		s.metrics.recordEnrollment(resultError)
		s.logger.Error("build host prefixes", "error", err, "host_id", host.ID)
		writeError(w, http.StatusInternalServerError, "enrollment failed")
		return
	}

	unsafeNetworks, err := models.ParseUnsafeNetworks(host.UnsafeNetworks)
	if err != nil {
		s.metrics.recordEnrollment(resultError)
		s.logger.Error("build unsafe networks", "error", err, "host_id", host.ID)
		writeError(w, http.StatusInternalServerError, "enrollment failed")
		return
	}

	hostCert, caCertPEM, err := s.signForHost(r.Context(), host, pki.SignRequest{
		Name: host.Name, PublicKey: pubKey, Networks: prefixes, UnsafeNetworks: unsafeNetworks,
		Groups: host.Groups, Duration: pki.DefaultAgentCertDuration,
	})
	if err != nil {
		if errors.Is(err, store.ErrCARetired) {
			s.metrics.recordEnrollment(resultDenied)
			writeError(w, http.StatusForbidden, err.Error())
			return
		}
		s.metrics.recordEnrollment(resultError)
		s.logger.Error("sign certificate", "error", err)
		writeError(w, http.StatusInternalServerError, "enrollment failed")
		return
	}
	s.metrics.recordSignature(host.CAID)

	// Post-sign work — no CA lock needed
	certPEM, err := hostCert.MarshalPEM()
	if err != nil {
		s.metrics.recordEnrollment(resultError)
		s.logger.Error("marshal cert PEM", "error", err)
		writeError(w, http.StatusInternalServerError, "enrollment failed")
		return
	}

	fp, err := hostCert.Fingerprint()
	if err != nil {
		s.metrics.recordEnrollment(resultError)
		s.logger.Error("cert fingerprint", "error", err)
		writeError(w, http.StatusInternalServerError, "enrollment failed")
		return
	}

	// Capture rekey state before the atomic consume: the store clears
	// pending_rekey inside the enrollment transaction, so the flag must
	// be read before ConsumeTokenAndEnrollHostWithProfile runs.
	isRekey := host.PendingRekey

	// Atomically consume the single-use token and enroll the host with its
	// freshly-signed cert. Consuming here (rather than up front) means a
	// transient failure during signing leaves the token usable for retry; a
	// concurrent enrollment that already consumed it loses the CAS and gets 409.
	configVersion, err := s.store.ConsumeTokenAndEnrollHostWithProfile(r.Context(), host.ID, req.Token, certPEM, fp,
		hostCert.NotBefore(), hostCert.NotAfter(), req.SigningPubPEM, profile, &signedIdentity)
	if err != nil {
		if errors.Is(err, store.ErrTokenUsed) {
			s.metrics.recordEnrollment(resultDenied)
			writeError(w, http.StatusConflict, "enrollment token already used")
			return
		}
		if errors.Is(err, store.ErrIssuanceNotAllowed) {
			s.metrics.recordEnrollment(resultDenied)
			writeError(w, http.StatusForbidden, "host is blocked")
			return
		}
		if errors.Is(err, store.ErrCARetired) {
			s.metrics.recordEnrollment(resultDenied)
			writeError(w, http.StatusForbidden, err.Error())
			return
		}
		s.metrics.recordEnrollment(resultError)
		s.logger.Error("consume token and enroll host", "error", err)
		writeError(w, http.StatusInternalServerError, "enrollment failed")
		return
	}

	// Reload after the transaction so the enrollment response never renders
	// configuration from the pre-sign snapshot when a concurrent host edit won.
	// The transaction retains pending_rekey in that case, so the certificate is
	// retried with this durable identity on the next poll.
	host, err = s.store.GetHost(r.Context(), host.ID)
	if err != nil {
		s.metrics.recordEnrollment(resultError)
		s.logger.Error("reload host after enrollment", "error", err, "host", tok.HostID)
		writeError(w, http.StatusInternalServerError, "enrollment failed")
		return
	}
	configYAML, err := s.renderHostConfig(r.Context(), host)
	if err != nil {
		s.metrics.recordEnrollment(resultError)
		s.logger.Error("generate config", "error", err)
		writeError(w, http.StatusInternalServerError, "enrollment failed")
		return
	}

	s.metrics.recordEnrollment(resultOK)
	if isRekey {
		s.logger.Info("host rekey completed", "host", host.Name, "host_id", host.ID, "fingerprint", fp)
		s.recordAuditAction(r.Context(), auditHostRekeyCompleted, host.ID, "fingerprint="+fp)
	} else {
		s.logger.Info("host enrolled", "host", host.Name, "host_id", host.ID, "fingerprint", fp)
		s.recordAuditAction(r.Context(), auditHostEnrolled, host.ID, "fingerprint="+fp)
	}
	s.emit(webhook.Scope{CAID: host.CAID}, "host.enrolled", map[string]any{
		"host_id":     host.ID,
		"host_name":   host.Name,
		"network_id":  host.NetworkID,
		"ca_id":       host.CAID,
		"fingerprint": fp,
	})
	if !profile.ConfigAckV1 {
		configVersion = 0
	}
	writeJSON(w, http.StatusOK, enrollResponse{
		CertificatePEM:   string(certPEM),
		CACertificatePEM: string(caCertPEM),
		ConfigYAML:       string(configYAML),
		ConfigVersion:    configVersion,
	})
}

// renderHostConfig produces the Nebula config.yml for the given host, resolving
// the network's enrolled lighthouses and applying per-host advanced overrides.
func (s *Server) renderHostConfig(ctx context.Context, host *models.Host) ([]byte, error) {
	var blocklist []string
	if host.CAID != "" {
		successor, err := s.agentCASuccessor(ctx, host.CAID)
		if err != nil {
			return nil, fmt.Errorf("get successor for config: %w", err)
		}
		blocklist, err = s.agentBlocklist(ctx, host.CAID, successor)
		if err != nil {
			return nil, fmt.Errorf("get blocklist for config: %w", err)
		}
	}
	return s.renderHostConfigWithBlocklist(ctx, host, blocklist)
}

func (s *Server) renderHostConfigWithBlocklist(ctx context.Context, host *models.Host, blocklist []string) ([]byte, error) {
	profile := models.DefaultAgentProfile()
	storedProfile, profileErr := s.store.GetHostAgentProfile(ctx, host.ID)
	if profileErr == nil {
		profile = storedProfile.AgentProfile()
	} else if !errors.Is(profileErr, store.ErrNotFound) {
		return nil, fmt.Errorf("get host agent profile: %w", profileErr)
	}
	lighthouses, err := s.getLighthouses(ctx, host.NetworkID)
	if err != nil {
		return nil, fmt.Errorf("get lighthouses: %w", err)
	}
	relays, err := s.getRelays(ctx, host.NetworkID)
	if err != nil {
		return nil, fmt.Errorf("get relays: %w", err)
	}

	// Validate family-match for unsafe_routes
	if adv := host.Advanced; adv != nil {
		for _, u := range adv.UnsafeRoutes {
			routePrefix, err := netip.ParsePrefix(u.Route)
			if err != nil {
				return nil, fmt.Errorf("parse route %q: %w", u.Route, err)
			}
			viaAddr, err := netip.ParseAddr(u.Via)
			if err != nil {
				return nil, fmt.Errorf("parse via %q: %w", u.Via, err)
			}

			// Check family match between route and via
			if routePrefix.Addr().Is4() != viaAddr.Is4() {
				family := "IPv6"
				if routePrefix.Addr().Is4() {
					family = "IPv4"
				}
				return nil, fmt.Errorf("unsafe_route family mismatch: route %s (requires %s via address) but via %s uses different family", u.Route, family, u.Via)
			}

			// Check that host has at least one address in the same family as via
			hasFamily := false
			for _, addr := range host.NebulaIPs {
				hostAddr, _ := netip.ParseAddr(addr)
				if hostAddr.Is4() == viaAddr.Is4() {
					hasFamily = true
					break
				}
			}
			if !hasFamily {
				family := "IPv6"
				if viaAddr.Is4() {
					family = "IPv4"
				}
				return nil, fmt.Errorf("unsafe_route family mismatch: route %s needs %s host address but host %q has no %s addresses", u.Route, family, host.Name, family)
			}
		}
	}

	fwInbound, fwOutbound, err := configinput.NetworkFirewall(ctx, s.store, host.NetworkID)
	if err != nil {
		return nil, err
	}

	input := configgen.GeneratorInput{
		HostName:         host.Name,
		NebulaIPs:        host.NebulaIPs,
		IsLighthouse:     host.IsLighthouse,
		IsRelay:          host.IsRelay,
		CACertPath:       profile.NebulaCAPath,
		CertPath:         profile.NebulaCertPath,
		KeyPath:          profile.NebulaKeyPath,
		ListenPort:       host.ListenPort,
		Lighthouses:      lighthouses,
		Relays:           relays,
		AdvertiseAddrs:   host.AdvertiseEndpoints(),
		FirewallInbound:  fwInbound,
		FirewallOutbound: fwOutbound,
		Blocklist:        blocklist,
	}
	configinput.ApplyHostAdvanced(&input, host.Advanced)
	input.Runtime = configinput.HostRuntime(host)
	hostDNS, err := loadNetworkHostDNS(ctx, s.store, host.NetworkID)
	if err != nil {
		return nil, fmt.Errorf("get host dns: %w", err)
	}
	input.HostDNS = generatorHostDNS(hostDNS)

	return configgen.Generate(input)
}

// getRelays returns overlay addresses of enrolled relay hosts. Pending,
// importing and blocked rows are excluded until they are safe to advertise.
func (s *Server) getRelays(ctx context.Context, networkID string) ([]string, error) {
	hosts, err := s.store.ListHosts(ctx, store.HostFilter{NetworkID: networkID, Status: models.HostStatusEnrolled})
	if err != nil {
		return nil, err
	}
	return configinput.Relays(hosts), nil
}

// getLighthouses returns every enrolled lighthouse in the given network. Pending
// or blocked lighthouses are excluded so peer configs never advertise hosts that
// cannot yet (or no longer) accept traffic.
func (s *Server) getLighthouses(ctx context.Context, networkID string) ([]configgen.LighthouseInfo, error) {
	hosts, err := s.store.ListHosts(ctx, store.HostFilter{
		NetworkID: networkID,
		Status:    models.HostStatusEnrolled,
	})
	if err != nil {
		return nil, err
	}

	return configinput.Lighthouses(hosts), nil
}
