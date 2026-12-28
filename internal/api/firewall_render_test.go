package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/forgekeep/nebula-mesh/internal/configgen"
	"github.com/forgekeep/nebula-mesh/internal/models"
)

// renderTestHost inserts a minimal enrolled host into netID and returns it.
func renderTestHost(t *testing.T, srv *Server, netID string) *models.Host {
	t.Helper()
	host := &models.Host{
		ID: "fw-host", NetworkID: netID, Name: "fw-peer",
		NebulaIPs: []string{"192.168.100.20"}, Groups: []string{},
		Role: models.HostRoleHost, Status: models.HostStatusEnrolled,
		CreatedAt: time.Now(), UpdatedAt: time.Now(),
	}
	if err := srv.store.CreateHost(context.Background(), host); err != nil {
		t.Fatal(err)
	}
	return host
}

// TestRenderHostConfig_AppliesStoredFirewallRules is the M1 regression: a
// network's stored firewall policy must reach the generated agent config.
// Before the fix the renderer hardcoded icmp-inbound/allow-all-outbound and
// ignored getFirewallRules entirely, so an operator's policy was accepted and
// echoed by the API but never enforced. The distinctive group name cannot
// appear in the hardcoded default, so its presence proves the stored rule was
// rendered.
func TestRenderHostConfig_AppliesStoredFirewallRules(t *testing.T) {
	srv, _ := newTestServer(t)
	netID := createNetwork(t, srv)
	ctx := context.Background()

	const policy = `{"inbound":[{"port":"443","proto":"tcp","group":"auditors-only"}],` +
		`"outbound":[{"port":"any","proto":"any","group":"any"}]}`
	if err := srv.store.SetNetworkConfig(ctx, netID, "firewall", policy); err != nil {
		t.Fatal(err)
	}

	host := renderTestHost(t, srv, netID)
	cfg, err := srv.renderHostConfig(ctx, host)
	if err != nil {
		t.Fatal(err)
	}
	out := string(cfg)
	if !strings.Contains(out, "auditors-only") {
		t.Errorf("rendered config does not contain the stored firewall group; rules were not applied\n%s", out)
	}
	if !strings.Contains(out, `port: "443"`) {
		t.Errorf("rendered config does not contain the stored firewall port\n%s", out)
	}
}

// TestRenderHostConfig_DefaultFirewallWhenNoneStored pins that a network with
// no firewall policy keeps the safe baseline (icmp inbound), so the fix does
// not silently change behavior for networks that never configured rules.
func TestRenderHostConfig_DefaultFirewallWhenNoneStored(t *testing.T) {
	srv, _ := newTestServer(t)
	netID := createNetwork(t, srv)
	ctx := context.Background()

	host := renderTestHost(t, srv, netID)
	cfg, err := srv.renderHostConfig(ctx, host)
	if err != nil {
		t.Fatal(err)
	}
	out := string(cfg)
	if !strings.Contains(out, "icmp") {
		t.Errorf("rendered config missing the default icmp inbound rule\n%s", out)
	}
	if strings.Contains(out, "auditors-only") {
		t.Errorf("rendered config unexpectedly contains a custom group with no policy stored\n%s", out)
	}
}

// TestRenderHostConfig_UnusableFirewallIsAnError pins that a stored policy
// with a rule Nebula refuses, or would widen, renders no config at all. The
// baseline in its place would close the services the policy opens and lift its
// outbound restrictions.
func TestRenderHostConfig_UnusableFirewallIsAnError(t *testing.T) {
	for name, rule := range map[string]string{
		"empty group (work-322fy)": `{"port":"22","proto":"tcp","group":""}`,
		"group and cidr":           `{"port":"443","proto":"tcp","group":"web","cidr":"10.77.0.0/24"}`,
		"port out of range":        `{"port":"70000","proto":"tcp","group":"web"}`,
	} {
		t.Run(name, func(t *testing.T) {
			srv, _ := newTestServer(t)
			netID := createNetwork(t, srv)
			ctx := context.Background()
			if err := srv.store.SetNetworkConfig(ctx, netID, "firewall", `{"inbound":[`+rule+`],"outbound":[]}`); err != nil {
				t.Fatal(err)
			}

			cfg, err := srv.renderHostConfig(ctx, renderTestHost(t, srv, netID))
			if !errors.Is(err, configgen.ErrFirewallPolicy) || !strings.Contains(err.Error(), "inbound rule 0") {
				t.Errorf("err = %v, want ErrFirewallPolicy naming the rule", err)
			}
			if cfg != nil {
				t.Errorf("rendered a config for an unusable policy\n%s", cfg)
			}
		})
	}
}

// renderedFirewall is what these tests read of a rendered config.
type renderedFirewall struct {
	Firewall struct {
		Inbound  []map[string]any `yaml:"inbound"`
		Outbound []map[string]any `yaml:"outbound"`
	} `yaml:"firewall"`
}

// legacyFirewallPolicy has a port that Nebula 1.10 loads as 443 and newer
// releases refuse, and it restricts the outbound traffic.
const legacyFirewallPolicy = `{"inbound":[{"port":"+443","proto":"tcp","group":"web"},{"port":"22","proto":"tcp","group":"admins"}],` +
	`"outbound":[{"port":"53","proto":"udp","group":"dns"}]}`

// TestRenderHostConfig_LegacyPortKeepsThePolicy: one legacy port must not
// replace the policy with the baseline, which is ICMP-only inbound and
// allow-all outbound.
func TestRenderHostConfig_LegacyPortKeepsThePolicy(t *testing.T) {
	srv, _ := newTestServer(t)
	netID := createNetwork(t, srv)
	ctx := context.Background()
	if err := srv.store.SetNetworkConfig(ctx, netID, "firewall", legacyFirewallPolicy); err != nil {
		t.Fatal(err)
	}

	cfg, err := srv.renderHostConfig(ctx, renderTestHost(t, srv, netID))
	if err != nil {
		t.Fatal(err)
	}
	var got renderedFirewall
	if err := yaml.Unmarshal(cfg, &got); err != nil {
		t.Fatal(err)
	}
	want := renderedFirewall{}
	want.Firewall.Inbound = []map[string]any{
		{"port": "443", "proto": "tcp", "group": "web"},
		{"port": "22", "proto": "tcp", "group": "admins"},
	}
	want.Firewall.Outbound = []map[string]any{{"port": "53", "proto": "udp", "group": "dns"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("firewall = %+v, want %+v", got.Firewall, want.Firewall)
	}
}

// TestPoll_SEC_PERSIST_001_UnusableFirewallKeepsLastConfig: a poll delivers no
// config while the stored policy cannot be rendered, and does not record the
// version as delivered, so the host receives it once the policy is corrected.
func TestPoll_SEC_PERSIST_001_UnusableFirewallKeepsLastConfig(t *testing.T) {
	srv, st := newTestServer(t)
	agent := enrolledFixture(t, srv)
	ctx := context.Background()
	host, err := st.GetHost(ctx, agent.hostID)
	if err != nil {
		t.Fatal(err)
	}
	poll := func() agentUpdatesResponse {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/agent/updates", nil)
		signPoll(t, req, agent)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("poll: %d / %s", rec.Code, rec.Body.String())
		}
		var resp agentUpdatesResponse
		if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
			t.Fatal(err)
		}
		return resp
	}

	before, err := st.GetHostConfigVersion(ctx, agent.hostID)
	if err != nil {
		t.Fatal(err)
	}
	const unusable = `{"inbound":[{"port":"70000","proto":"tcp","group":"web"}],"outbound":[{"port":"53","proto":"udp","group":"dns"}]}`
	if err := st.SetNetworkConfigAndBumpVersion(ctx, host.NetworkID, "firewall", unusable); err != nil {
		t.Fatal(err)
	}
	if err := st.AddToBlocklist(ctx, "beef", "", "test"); err != nil {
		t.Fatal(err)
	}
	if err := st.SetPendingRekey(ctx, host.ID); err != nil {
		t.Fatal(err)
	}
	resp := poll()
	if resp.ConfigYAML != nil {
		t.Errorf("delivered a config for an unusable policy\n%s", *resp.ConfigYAML)
	}
	// The agent adds the blocklist to its last config. A rekey would take
	// precedence over it, only to be refused by the enrollment.
	if !resp.HasUpdates || !slices.Contains(resp.Blocklist, "beef") || resp.RekeyRequired {
		t.Errorf("has_updates = %v, blocklist = %v, rekey = %v, want the blocklist and no rekey", resp.HasUpdates, resp.Blocklist, resp.RekeyRequired)
	}
	after, err := st.GetHostConfigVersion(ctx, agent.hostID)
	if err != nil {
		t.Fatal(err)
	}
	if after != before {
		t.Errorf("host config version = %d, want %d: nothing was delivered", after, before)
	}

	if err := st.SetNetworkConfigAndBumpVersion(ctx, host.NetworkID, "firewall", legacyFirewallPolicy); err != nil {
		t.Fatal(err)
	}
	if resp := poll(); resp.ConfigYAML == nil || !resp.RekeyRequired {
		t.Errorf("after the correction: config = %v, rekey = %v, want both", resp.ConfigYAML != nil, resp.RekeyRequired)
	}
}

// TestEnroll_SEC_REPLAY_001_UnusableFirewallKeepsToken: the config is rendered
// after the token is consumed, so an unusable policy is refused before it, and
// the same token enrolls the host once the policy is corrected.
func TestEnroll_SEC_REPLAY_001_UnusableFirewallKeepsToken(t *testing.T) {
	srv, st := newTestServer(t)
	netID := createNetwork(t, srv)
	ctx := context.Background()
	const unusable = `{"inbound":[{"port":"22","proto":"tcp","group":""}],"outbound":[]}`
	if err := st.SetNetworkConfig(ctx, netID, "firewall", unusable); err != nil {
		t.Fatal(err)
	}

	body, _ := json.Marshal(createHostRequest{NetworkID: netID, Name: "new-host", NebulaIPs: []string{"192.168.100.41"}})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/hosts", bytes.NewReader(body))
	authRequest(req)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create host: %d / %s", rec.Code, rec.Body.String())
	}
	var created createHostResponse
	if err := json.NewDecoder(rec.Body).Decode(&created); err != nil {
		t.Fatal(err)
	}

	if rec := enrollWithToken(t, srv, created.EnrollmentToken); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "inbound rule 0") {
		t.Fatalf("enroll with an unusable policy: %d / %s, want 409 naming the rule", rec.Code, rec.Body.String())
	}
	host, err := st.GetHost(ctx, created.Host.ID)
	if err != nil {
		t.Fatal(err)
	}
	if host.Status != models.HostStatusPending || host.CertFingerprint != "" {
		t.Errorf("host = %s with certificate %q, want it still pending", host.Status, host.CertFingerprint)
	}

	if err := st.SetNetworkConfig(ctx, netID, "firewall", legacyFirewallPolicy); err != nil {
		t.Fatal(err)
	}
	if rec := enrollWithToken(t, srv, created.EnrollmentToken); rec.Code != http.StatusOK {
		t.Fatalf("enroll with the same token after the correction: %d / %s", rec.Code, rec.Body.String())
	}
}

// TestRenderHostConfig_AppendsHostFirewallInbound: per-host inbound rules
// (advanced.firewall_inbound) must be rendered after the network-wide
// policy, additively — the network baseline must remain present.
func TestRenderHostConfig_AppendsHostFirewallInbound(t *testing.T) {
	srv, _ := newTestServer(t)
	netID := createNetwork(t, srv)
	ctx := context.Background()

	const policy = `{"inbound":[{"port":"443","proto":"tcp","group":"auditors-only"}],` +
		`"outbound":[{"port":"any","proto":"any","group":"any"}]}`
	if err := srv.store.SetNetworkConfig(ctx, netID, "firewall", policy); err != nil {
		t.Fatal(err)
	}

	host := renderTestHost(t, srv, netID)
	host.Advanced = &models.HostAdvanced{
		FirewallInbound: []models.HostFirewallRule{
			{Port: "22", Proto: "tcp", Group: "bastion-admins"},
		},
	}

	cfg, err := srv.renderHostConfig(ctx, host)
	if err != nil {
		t.Fatal(err)
	}
	out := string(cfg)
	if !strings.Contains(out, "auditors-only") {
		t.Errorf("network policy rule missing from rendered config\n%s", out)
	}
	if !strings.Contains(out, "bastion-admins") {
		t.Errorf("per-host firewall rule missing from rendered config\n%s", out)
	}
	if !strings.Contains(out, `port: "22"`) {
		t.Errorf("per-host firewall port missing from rendered config\n%s", out)
	}
	if netIdx, hostIdx := strings.Index(out, "auditors-only"), strings.Index(out, "bastion-admins"); netIdx > hostIdx {
		t.Errorf("network rule should render before the per-host rule\n%s", out)
	}
}

// TestRenderHostConfig_AppliesStoredCIDRRules is the end-to-end path for the
// cidr / local_cidr fields: a stored policy using them must reach the agent
// config as `cidr:` / `local_cidr:` keys, and a cidr-selected rule must not
// pick up a `host: any` on the way — Nebula OR's the peer selectors, so that
// would match every peer and discard the prefix restriction.
func TestRenderHostConfig_AppliesStoredCIDRRules(t *testing.T) {
	srv, _ := newTestServer(t)
	netID := createNetwork(t, srv)
	ctx := context.Background()

	const policy = `{"inbound":[` +
		`{"port":"443","proto":"tcp","cidr":"10.77.0.0/24"},` +
		`{"port":"22","proto":"tcp","group":"admins-only","local_cidr":"192.0.2.0/24"}],` +
		`"outbound":[{"port":"any","proto":"any","group":"any"}]}`
	if err := srv.store.SetNetworkConfig(ctx, netID, "firewall", policy); err != nil {
		t.Fatal(err)
	}

	host := renderTestHost(t, srv, netID)
	cfg, err := srv.renderHostConfig(ctx, host)
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		Firewall struct {
			Inbound []map[string]any `yaml:"inbound"`
		} `yaml:"firewall"`
	}
	if err := yaml.Unmarshal(cfg, &parsed); err != nil {
		t.Fatalf("rendered config is not valid YAML: %v\n%s", err, cfg)
	}
	in := parsed.Firewall.Inbound
	if len(in) != 2 {
		t.Fatalf("inbound rules = %d, want 2\n%s", len(in), cfg)
	}

	// The cidr-selected rule must carry the prefix and no host/group.
	if in[0]["cidr"] != "10.77.0.0/24" {
		t.Errorf("inbound[0].cidr = %v, want 10.77.0.0/24", in[0]["cidr"])
	}
	if _, ok := in[0]["host"]; ok {
		t.Errorf("cidr-selected rule gained host, widening it to every peer: %v", in[0])
	}
	if _, ok := in[0]["group"]; ok {
		t.Errorf("cidr-selected rule gained group: %v", in[0])
	}

	if in[1]["group"] != "admins-only" || in[1]["local_cidr"] != "192.0.2.0/24" {
		t.Errorf("inbound[1] = %v, want group admins-only with local_cidr 192.0.2.0/24", in[1])
	}
}
