package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

// blocklistPoller polls a server that has a blocklist but no config for the
// host, which is what a policy that cannot be rendered leaves.
func blocklistPoller(t *testing.T, response *UpdatesResponse, config string) (p *Poller, configPath string) {
	t.Helper()
	dir := t.TempDir()
	seedSigningKeyAt(t, dir)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(response)
	}))
	t.Cleanup(server.Close)
	configPath = filepath.Join(dir, "config.yml")
	if config != "" {
		config = strings.ReplaceAll(config, "%DIR%", dir)
		if err := os.WriteFile(configPath, []byte(config), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return newTestPoller(t, PollerConfig{
		ServerURL: server.URL, Fingerprint: "fp", DataDir: dir,
		PIDFile: filepath.Join(dir, "nebula.pid"), Interval: time.Hour,
	}), configPath
}

func readConfig(t *testing.T, path string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var config map[string]any
	if err := yaml.Unmarshal(raw, &config); err != nil {
		t.Fatal(err)
	}
	return config
}

const lastConfigPKI = "pki:\n  ca: %DIR%/ca.crt\n  cert: %DIR%/host.crt\n  key: %DIR%/host.key\n"

// TestPoll_SEC_PERSIST_001_RevocationsReachTheLastConfig: a host that keeps its
// last config still receives the revocations, and nothing else in it changes.
func TestPoll_SEC_PERSIST_001_RevocationsReachTheLastConfig(t *testing.T) {
	const firewall = "firewall:\n  inbound:\n    - {port: \"443\", proto: tcp, group: web}\n  outbound:\n    - {port: \"53\", proto: udp, group: dns}\n"
	for name, test := range map[string]struct {
		blocklist string
		want      []any
	}{
		"no blocklist":    {want: []any{"1234", "beef"}},
		"empty blocklist": {blocklist: "  blocklist:\n", want: []any{"1234", "beef"}},
		// An entry that the server no longer lists stays until it sends a config.
		"older blocklist": {blocklist: "  blocklist: [dead, beef]\n", want: []any{"dead", "beef", "1234"}},
	} {
		t.Run(name, func(t *testing.T) {
			response := &UpdatesResponse{HasUpdates: true, Blocklist: []string{"1234", "beef"}}
			p, configPath := blocklistPoller(t, response, lastConfigPKI+test.blocklist+firewall)
			reloads := 0
			p.signalFunc = func(context.Context) error { reloads++; return nil }
			want := readConfig(t, configPath)
			want["pki"].(map[string]any)["blocklist"] = test.want

			for range 2 {
				if err := p.PollOnce(context.Background()); err != nil {
					t.Fatal(err)
				}
			}
			if got := readConfig(t, configPath); !reflect.DeepEqual(got, want) {
				t.Errorf("config = %v, want %v", got, want)
			}
			if reloads != 1 {
				t.Errorf("reloads = %d, want 1: the second poll brings nothing new", reloads)
			}
		})
	}
}

// The entries are on disk after a failed reload, so the next poll sees nothing
// to add and has to remember that Nebula did not load them.
func TestPoll_SEC_PERSIST_001_RevocationReloadIsRetried(t *testing.T) {
	p, _ := blocklistPoller(t, &UpdatesResponse{HasUpdates: true, Blocklist: []string{"beef"}}, lastConfigPKI)
	reloads := 0
	p.signalFunc = func(context.Context) error {
		reloads++
		if reloads == 1 {
			return errors.New("nebula is not running")
		}
		return nil
	}
	for range 3 {
		if err := p.PollOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if reloads != 2 {
		t.Errorf("reloads = %d, want 2: one that fails and its retry", reloads)
	}
}

// The agent stops after it wrote the entries and before Nebula loaded them. The
// next process finds them on disk and still has to reload, once.
func TestPoll_SEC_PERSIST_001_RevocationReloadSurvivesARestart(t *testing.T) {
	p, configPath := blocklistPoller(t, &UpdatesResponse{HasUpdates: true, Blocklist: []string{"beef"}}, lastConfigPKI)
	p.signalFunc = func(context.Context) error { panic("agent killed") }
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("the first poll did not reach the reload")
			}
		}()
		_ = p.PollOnce(context.Background())
	}()
	if raw, err := os.ReadFile(configPath); err != nil || !strings.Contains(string(raw), "beef") {
		t.Fatalf("config = %q, %v, want the revocation on disk", raw, err)
	}

	restarted := newTestPoller(t, p.config)
	reloads := 0
	restarted.signalFunc = func(context.Context) error { reloads++; return nil }
	for range 2 {
		if err := restarted.PollOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if reloads != 1 {
		t.Errorf("reloads = %d, want 1", reloads)
	}
}

// A config that cannot take the revocations must not hold back a renewal.
func TestPoll_RevocationErrorKeepsTheRenewal(t *testing.T) {
	for name, config := range map[string]string{
		"no config":  "",
		"no pki":     "firewall: {}\n",
		"other keys": "pki:\n  ca: /elsewhere/ca.crt\n",
	} {
		t.Run(name, func(t *testing.T) {
			certificate := validPollerHostCertificate(t)
			p, configPath := blocklistPoller(t, &UpdatesResponse{
				HasUpdates: true, Blocklist: []string{"beef"}, CertificatePEM: &certificate,
			}, config)
			if err := p.PollOnce(context.Background()); err != nil {
				t.Fatal(err)
			}
			if got, err := os.ReadFile(p.nebulaCertPath()); err != nil || string(got) != certificate {
				t.Errorf("certificate was not renewed: %v", err)
			}
			if got, _ := os.ReadFile(configPath); string(got) != config {
				t.Errorf("config changed: %q", got)
			}
		})
	}
}
