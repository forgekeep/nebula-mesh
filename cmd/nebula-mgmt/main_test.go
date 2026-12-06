package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// SEC-CLI-001: rejected argv secrets must not reach the management API or diagnostics.
func TestManagementCLIRejectsLiteralCredentials(t *testing.T) {
	const marker = "synthetic-credential-marker"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("rejected command reached the management API")
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer server.Close()
	for _, group := range []struct {
		run      func([]string) error
		commands string
	}{
		{runHost, "create list delete block unblock"},
		{runNetwork, "create list"},
		{runUser, "create list disable enable"},
		{runCA, "create import list delete rotate"},
		{runAPIKey, "create revoke"},
	} {
		for _, command := range strings.Fields(group.commands) {
			for _, flag := range []string{"api-key", "password"} {
				for _, args := range [][]string{{"--" + flag, marker}, {"-" + flag + "=" + marker}} {
					err := group.run(append([]string{command, "--server", server.URL}, args...))
					if err == nil || !strings.Contains(err.Error(), "--"+flag+"-file") || strings.Contains(err.Error(), marker) {
						t.Fatalf("%s %s: expected replacement flag hint without the credential, got %v", command, flag, err)
					}
				}
			}
		}
	}
}

func credentialFixture(t *testing.T, value string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("management credential files require Unix file permissions")
	}
	path := filepath.Join(t.TempDir(), "credential")
	if err := os.WriteFile(path, []byte(value), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRunCAImport_IsWired(t *testing.T) {
	err := runCA([]string{
		"import",
		"--server", "http://mesh.example.com",
		"--api-key-file", credentialFixture(t, "test-operator-fixture\n"),
		"--name", "existing",
		"--cert-file", "/missing/ca.crt",
		"--key-file", "/missing/ca.key",
	})
	if err == nil || !strings.Contains(err.Error(), "CA private key import requires HTTPS") {
		t.Fatalf("runCA(import) error = %v", err)
	}
}

func TestHostActionManagementServerDefault(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"default", nil, "http://127.0.0.1:8080"},
		{"override", []string{"--server", "https://mgmt.example.test"}, "https://mgmt.example.test"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			called := false
			args := append([]string{"--api-key-file", credentialFixture(t, "test-operator-fixture\n"), "--id", "test-host"}, tc.args...)
			if err := runHostAction(args, "host block", func(serverURL, _, _ string) error {
				called = true
				if serverURL != tc.want {
					t.Errorf("server URL = %q, want %q", serverURL, tc.want)
				}
				return nil
			}); err != nil || !called {
				t.Fatalf("action called = %v, error = %v", called, err)
			}
		})
	}
}

// TestRun_UnknownCommand_Errors pins the top-level dispatch: an unrecognized
// command must be a usage error, never a silent no-op.
func TestRun_UnknownCommand_Errors(t *testing.T) {
	if err := runHost([]string{"crate", "--name", "x"}); err == nil ||
		!strings.Contains(err.Error(), "unknown host subcommand") || strings.Contains(err.Error(), "crate") {
		t.Errorf("runHost(crate) error = %v, want unknown-subcommand error without the value", err)
	}
	if err := runCA([]string{"rotat"}); err == nil ||
		!strings.Contains(err.Error(), "unknown ca subcommand") || strings.Contains(err.Error(), "rotat") {
		t.Errorf("runCA(rotat) error = %v, want unknown-subcommand error without the value", err)
	}
}

// TestManagementCLI_SEC_DIAGNOSTIC_001_DoesNotEchoUnclassifiedInput covers
// the management paths where an API key or password can land in a rejected
// command word or positional operand.
func TestManagementCLI_SEC_DIAGNOSTIC_001_DoesNotEchoUnclassifiedInput(t *testing.T) {
	tests := []struct {
		name  string
		value string
		call  func(string) error
	}{
		{
			name:  "API-key-like host subcommand",
			value: "test-api-key-ThisIsNotReal",
			call:  func(value string) error { return runHost([]string{value}) },
		},
		{
			name:  "password-like user create operand",
			value: "correct-horse-battery-staple",
			call: func(value string) error {
				return runUser([]string{"create", value, "--api-key-file", "test-key"})
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := test.call(test.value)
			if err == nil {
				t.Fatal("unclassified input accepted; want a usage error")
			}
			if strings.Contains(err.Error(), test.value) {
				t.Errorf("unclassified input leaked into error: %v", err)
			}
		})
	}
}

// TestRejectsStrayPositionalArgs — Go's flag parser stops at the first
// non-flag token, so a stray operand silently drops every flag after it.
// `host create extra --name x` used to run with no name at all; it must be a
// usage error instead.
func TestRejectsStrayPositionalArgs(t *testing.T) {
	cases := []struct {
		name string
		call func() error
	}{
		{"host create", func() error {
			return runHost([]string{"create", "extra", "--name", "x", "--api-key-file", "k", "--ip", "10.0.0.1", "--network", "n"})
		}},
		{"host list", func() error { return runHost([]string{"list", "extra", "--api-key-file", "k"}) }},
		{"network create", func() error {
			return runNetwork([]string{"create", "extra", "--name", "n", "--cidr", "10.0.0.0/24", "--api-key-file", "k"})
		}},
		{"user create", func() error { return runUser([]string{"create", "extra", "--api-key-file", "k"}) }},
		{"apikey create", func() error {
			return runAPIKey([]string{"create", "extra", "--api-key-file", "k", "--operator", "o"})
		}},
		{"ops mint-admin-key", func() error { return runOps([]string{"mint-admin-key", "extra", "--config", "c"}) }},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			err := test.call()
			if err == nil || !strings.Contains(err.Error(), "unexpected argument") || strings.Contains(err.Error(), "extra") {
				t.Errorf("error = %v, want the stray operand rejected", err)
			}
		})
	}
}

// TestCARotate_RequiresExactlyOneOperand — `ca rotate` is the one command
// with a positional operand. A second one means a flag was swallowed, which
// would otherwise rotate whichever CA happened to be parsed first.
func TestCARotate_RequiresExactlyOneOperand(t *testing.T) {
	if err := runCA([]string{"rotate", "--api-key-file", "k", "ca-1", "ca-2"}); err == nil ||
		!strings.Contains(err.Error(), "usage:") {
		t.Errorf("two operands: error = %v, want usage error", err)
	}
	if err := runCA([]string{"rotate", "--api-key-file", "k"}); err == nil ||
		!strings.Contains(err.Error(), "usage:") {
		t.Errorf("no operand: error = %v, want usage error", err)
	}
}
