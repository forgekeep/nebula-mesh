//go:build !unix

package main

import "fmt"

func readCredentialFile(_, flagName string) (string, error) {
	return "", fmt.Errorf("%s requires Unix file permissions", flagName)
}
