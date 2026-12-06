//go:build unix

package main

import (
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

const maxCredentialBytes = 16 << 10

func readCredentialFile(path, flagName string) (string, error) {
	if path == "" {
		return "", fmt.Errorf("%s is required", flagName)
	}
	file, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0) // #nosec G304 -- explicitly supplied credential path
	if err != nil {
		return "", fmt.Errorf("%s: cannot open credential file; use a regular file, not a symlink", flagName)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return "", fmt.Errorf("%s: cannot inspect credential file", flagName)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Geteuid()) || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 { // #nosec G115 -- effective Unix ID fits uid_t
		return "", fmt.Errorf("%s must name a private regular file owned by this user (use mode 0600)", flagName)
	}
	data, err := io.ReadAll(io.LimitReader(file, maxCredentialBytes+1))
	defer clear(data)
	if err != nil || len(data) > maxCredentialBytes || !utf8.Valid(data) {
		return "", fmt.Errorf("%s must contain UTF-8 text of at most %d bytes", flagName, maxCredentialBytes)
	}
	value := string(data)
	if line, ok := strings.CutSuffix(value, "\n"); ok {
		value = strings.TrimSuffix(line, "\r")
	}
	if value == "" {
		return "", fmt.Errorf("%s is empty", flagName)
	}
	return value, nil
}
