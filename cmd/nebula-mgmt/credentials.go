package main

import (
	"flag"
	"fmt"
	"strings"
	"unicode"
)

func parseRemoteFlags(fs *flag.FlagSet, args []string) error {
	for _, arg := range args {
		name, _, _ := strings.Cut(arg, "=")
		switch name {
		case "-api-key", "--api-key":
			return fmt.Errorf("--api-key is no longer accepted; use --api-key-file")
		case "-password", "--password":
			return fmt.Errorf("--password is no longer accepted; use --password-file")
		}
	}
	return fs.Parse(args)
}

func readAPIKey(path string) (string, error) {
	key, err := readCredentialFile(path, "--api-key-file")
	if err != nil {
		return "", err
	}
	if strings.ContainsFunc(key, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) {
		return "", fmt.Errorf("--api-key-file must contain one key without whitespace or control characters")
	}
	return key, nil
}
