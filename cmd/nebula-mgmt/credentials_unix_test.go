//go:build unix

package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestManagementCLIUsesCredentialFiles(t *testing.T) {
	const key = "synthetic-key-fixture"
	const password = " fixture password with spaces "
	keyFile := credentialFixture(t, key+"\n")
	passwordFile := credentialFixture(t, password+"\r\n")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/operators" || r.Header.Get("Authorization") != "Bearer "+key {
			t.Error("incorrect operator creation request")
		}
		var body map[string]string
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body["username"] != "fixture-user" || body["password"] != password {
			t.Error("password file contents were not preserved in the request")
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"id":"fixture-id","username":"fixture-user"}`)
	}))
	defer server.Close()
	if err := runUserCreate([]string{"--server", server.URL, "--username", "fixture-user", "--api-key-file", keyFile, "--password-file", passwordFile}); err != nil {
		t.Fatal(err)
	}
}

func TestCredentialFilesRefuseUnsafeInput(t *testing.T) {
	path := credentialFixture(t, "fixture\n")
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(t.TempDir(), "fifo")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil { // #nosec G302 -- intentionally unsafe fixture
		t.Fatal(err)
	}
	for name, invalid := range map[string]string{
		"missing":       "",
		"public":        path,
		"symlink":       link,
		"fifo":          fifo,
		"directory":     t.TempDir(),
		"empty":         credentialFixture(t, "\n"),
		"too large":     credentialFixture(t, strings.Repeat("x", maxCredentialBytes+1)),
		"invalid UTF-8": credentialFixture(t, "\xff"),
		"multiline key": credentialFixture(t, "first\nsecond"),
	} {
		t.Run(name, func(t *testing.T) {
			if value, err := readAPIKey(invalid); value != "" || err == nil || (invalid != "" && strings.Contains(err.Error(), invalid)) {
				t.Fatal("unsafe credential accepted, or its path exposed")
			}
		})
	}
}
