package main

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/forgekeep/nebula-mesh/internal/backup"
	"github.com/forgekeep/nebula-mesh/internal/cli"
)

func TestOpsBackupRestore_SEC_SECRET_001_RejectsPassphraseArgument(t *testing.T) {
	if len(os.Args) >= 4 && os.Args[2] == "--" {
		os.Args = append(os.Args[:1], os.Args[3:]...)
		main()
		return
	}
	for _, command := range []string{"backup", "restore"} {
		t.Run(command, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "unused")
			pathFlag := "--output"
			if command == "restore" {
				pathFlag = "--input"
			}
			const sentinel = "synthetic-passphrase-for-argument-rejection"
			cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestOpsBackupRestore_SEC_SECRET_001_RejectsPassphraseArgument$", "--", "ops", command, "--config", path, pathFlag, path, "--passphrase="+sentinel)
			output, err := cmd.CombinedOutput()
			if err == nil || !strings.Contains(string(output), "flag provided but not defined: -passphrase") || strings.Contains(string(output), sentinel) {
				t.Fatalf("expected legacy flag rejection without echo, got %v: %s", err, output)
			}
		})
	}
}

func runOpsWithInput(t *testing.T, input string, args ...string) error {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "stdin")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if _, err := f.WriteString(input); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	previous := os.Stdin
	os.Stdin = f
	defer func() { os.Stdin = previous }()
	return runOps(args)
}

func TestOpsBackupRestore_SEC_SECRET_001_RejectsInvalidPassphraseInput(t *testing.T) {
	for _, tc := range []struct{ name, input, want string }{
		{"empty", "", "input is empty"},
		{"oversized", strings.Repeat("x", (64<<10)+1), "input exceeds 65536 bytes"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "unused")
			for command, pathFlag := range map[string]string{"backup": "--output", "restore": "--input"} {
				err := runOpsWithInput(t, tc.input, command, "--config", path, pathFlag, path, "--passphrase-stdin")
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Errorf("%s returned %v, want passphrase input rejection before loading config", command, err)
				}
			}
		})
	}
}

func TestOpsBackupRestore_PassphraseStdin(t *testing.T) {
	t.Setenv("NEBULA_MGMT_MASTER_KEY", base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32))))
	writeConfig := func() (string, string) {
		dir := t.TempDir()
		cfg, db := filepath.Join(dir, "server.yml"), filepath.Join(dir, "nebula.db")
		contents := fmt.Sprintf("listen: ':8080'\ndata_dir: %q\ndb_path: %q\n", dir, db)
		if err := os.WriteFile(cfg, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
		return cfg, db
	}
	src, _ := writeConfig()
	dst, dstDB := writeConfig()
	if err := cli.Init(src); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(t.TempDir(), "backup.enc")
	passphrase := strings.Repeat("x", (64<<10)-1) + "\n"
	if err := runOpsWithInput(t, passphrase, "backup", "--config", src, "--output", archive, "--passphrase-stdin"); err != nil {
		t.Fatalf("encrypted backup: %v", err)
	}
	restore := []string{"restore", "--config", dst, "--input", archive}
	if err := runOps(restore); !errors.Is(err, backup.ErrPassphraseRequired) {
		t.Fatalf("restore without passphrase: %v", err)
	}
	restore = append(restore, "--passphrase-stdin")
	if err := runOpsWithInput(t, strings.TrimSuffix(passphrase, "\n"), restore...); !errors.Is(err, backup.ErrDecryptFailed) {
		t.Fatalf("restore with different bytes: %v", err)
	}
	if _, err := os.Stat(dstDB); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed restores must not create the destination: %v", err)
	}
	if err := runOpsWithInput(t, passphrase, restore...); err != nil {
		t.Fatalf("encrypted restore: %v", err)
	}
	if _, err := os.Stat(dstDB); err != nil {
		t.Fatalf("restored database: %v", err)
	}
}
