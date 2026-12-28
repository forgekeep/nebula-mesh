package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"uuid"

	"gopkg.in/yaml.v3"

	"github.com/forgekeep/nebula-mesh/internal/models"
	"github.com/forgekeep/nebula-mesh/internal/store"
)

func TestMobileBundle_SEC_PERSIST_001_RejectsRetiredCA(t *testing.T) {
	srv, st := newTestServer(t)
	ctx := t.Context()
	host := &models.Host{
		ID: "retired-mobile", NetworkID: createNetwork(t, srv),
		Name: "phone", NebulaIPs: []string{"192.168.100.50"},
		Kind: models.HostKindMobile, Role: models.HostRoleHost, Status: models.HostStatusPending, CAID: srv.defaultCAID,
	}
	if err := st.CreateHost(ctx, host); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateCAStatus(ctx, host.CAID, models.CAStatusRetired); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/hosts/"+host.ID+"/mobile-bundle", nil)
	authRequest(req)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("mobile bundle under retired CA: got HTTP %d, want 403", rec.Code)
	}
	if _, err := st.GetCertificateInfo(ctx, host.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("get certificate after denied issuance: got %v, want not found", err)
	}
}

// The operator who asks for the bundle is the one who can correct the policy,
// so the answer names the rule.
func TestMobileBundle_UnusableFirewallNamesTheRule(t *testing.T) {
	srv, st := newTestServer(t)
	ctx := t.Context()
	host := &models.Host{
		ID: "firewall-mobile", NetworkID: createNetwork(t, srv),
		Name: "phone", NebulaIPs: []string{"192.168.100.50"},
		Kind: models.HostKindMobile, Role: models.HostRoleHost, Status: models.HostStatusPending, CAID: srv.defaultCAID,
	}
	if err := st.CreateHost(ctx, host); err != nil {
		t.Fatal(err)
	}
	const unusable = `{"inbound":[],"outbound":[{"port":"abc","proto":"tcp","group":"web"}]}`
	if err := st.SetNetworkConfig(ctx, host.NetworkID, "firewall", unusable); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/hosts/"+host.ID+"/mobile-bundle", nil)
	authRequest(req)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "outbound rule 0") {
		t.Fatalf("mobile bundle with an unusable policy: %d / %s, want 409 naming the rule", rec.Code, rec.Body.String())
	}
}

// TestHandleMobileBundle_Success verifies the handler generates a mobile bundle
// for a mobile host and returns YAML with proper content-type header.
func TestHandleMobileBundle_Success(t *testing.T) {
	srv, st := newTestServer(t)
	netID := createNetwork(t, srv)

	// Create a mobile host
	now := time.Now()
	host := &models.Host{
		ID:        uuid.NewV4().String(),
		NetworkID: netID,
		Name:      "iphone-1",
		NebulaIPs: []string{"192.168.100.50"},
		Kind:      models.HostKindMobile,
		Variant:   models.HostVariantIOS,
		Role:      models.HostRoleHost,
		Status:    models.HostStatusPending,
		CAID:      srv.defaultCAID,
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := st.CreateHost(context.Background(), host); err != nil {
		t.Fatalf("create mobile host: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/hosts/"+host.ID+"/mobile-bundle", nil)
	authRequest(req)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body = %s", w.Code, w.Body.String())
	}

	// Check content-type header
	if ct := w.Header().Get("Content-Type"); ct != "application/yaml; charset=utf-8" {
		t.Errorf("Content-Type = %q, want 'application/yaml; charset=utf-8'", ct)
	}

	// Bundle inlines a freshly-minted X25519 private key — every cache
	// between server and operator must drop the response. X-Content-Type-Options
	// is covered by the securityHeaders middleware (cli/security_headers_test.go).
	// Regression for GHSA-6vgg-xhvh-38ff.
	for header, want := range map[string]string{
		"Cache-Control": "no-store",
		"Pragma":        "no-cache",
		"Expires":       "0",
	} {
		if got := w.Header().Get(header); got != want {
			t.Errorf("%s = %q, want %q", header, got, want)
		}
	}

	// Verify body is valid YAML with expected keys
	var yamlData map[string]interface{}
	if err := yaml.Unmarshal(w.Body.Bytes(), &yamlData); err != nil {
		t.Fatalf("parse YAML response: %v", err)
	}
	if _, ok := yamlData["pki"]; !ok {
		t.Error("YAML missing 'pki' key")
	}

	// Verify host status was updated to enrolled
	updated, err := st.GetHost(context.Background(), host.ID)
	if err != nil {
		t.Fatalf("get host after bundle: %v", err)
	}
	if updated.Status != models.HostStatusEnrolled {
		t.Errorf("host status = %q, want %q", updated.Status, models.HostStatusEnrolled)
	}
}

// TestHandleMobileBundle_RejectsNonMobile verifies non-mobile hosts get 400.
func TestHandleMobileBundle_RejectsNonMobile(t *testing.T) {
	srv, st := newTestServer(t)
	netID := createNetwork(t, srv)

	// Create an agent (non-mobile) host
	now := time.Now()
	host := &models.Host{
		ID:        uuid.NewV4().String(),
		NetworkID: netID,
		Name:      "agent-1",
		NebulaIPs: []string{"192.168.100.51"},
		Kind:      models.HostKindAgent,
		Role:      models.HostRoleHost,
		Status:    models.HostStatusPending,
		CAID:      srv.defaultCAID,
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := st.CreateHost(context.Background(), host); err != nil {
		t.Fatalf("create agent host: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/hosts/"+host.ID+"/mobile-bundle", nil)
	authRequest(req)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400; body = %s", w.Code, w.Body.String())
	}

	var errResp map[string]string
	if err := json.NewDecoder(w.Body).Decode(&errResp); err != nil {
		t.Fatalf("decode error response: %v", err)
	}
	if errResp["error"] == "" {
		t.Error("error response missing error message")
	}
}

// TestHandleMobileBundle_NotFound verifies missing host returns 404.
func TestHandleMobileBundle_NotFound(t *testing.T) {
	srv, _ := newTestServer(t)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/hosts/nonexistent/mobile-bundle", nil)
	authRequest(req)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404", w.Code)
	}
}

// TestHandleMobileBundle_Unauthorized verifies missing bearer auth returns 401.
func TestHandleMobileBundle_Unauthorized(t *testing.T) {
	srv, _ := newTestServer(t)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/hosts/anything/mobile-bundle", nil)
	// Note: no authRequest call — missing Authorization header
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", w.Code)
	}
}
