package agent

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"gopkg.in/yaml.v3"

	"github.com/forgekeep/nebula-mesh/internal/fsutil"
)

// revocationReloadFile, under the data dir, exists while Nebula may not have
// loaded revocations that are already in the config. No later poll would see a
// difference, so the mark is written before the config and survives an agent
// restart.
const revocationReloadFile = "nebula-revocation-reload-pending"

func (p *Poller) revocationReloadPath() string {
	return filepath.Join(p.config.DataDir, revocationReloadFile)
}

// revocationReloadPending counts a mark that cannot be checked as present: one
// reload too many is harmless.
func (p *Poller) revocationReloadPending() bool {
	_, err := os.Lstat(p.revocationReloadPath())
	return !errors.Is(err, os.ErrNotExist)
}

func (p *Poller) markRevocationReload() error {
	if err := fsutil.AtomicWriteFile(p.revocationReloadPath(), nil, 0o600); err != nil {
		return fmt.Errorf("mark revocation reload: %w", err)
	}
	return nil
}

func (p *Poller) clearRevocationReload() {
	if err := os.Remove(p.revocationReloadPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
		p.logger.Warn("cannot remove the mark of a revocation reload", "error", err)
	}
}

// revocationConfig returns the Nebula config on disk with the revoked
// fingerprints that it lacks, or nil when there is nothing to add.
//
// The server sends the blocklist on every poll, but Nebula reads it from the
// config, and the server cannot always render one: a network firewall policy
// may have no faithful rendering. The host then keeps its last config, and the
// revocations must still reach it. Entries are only added: removing one takes
// a config from the server.
func (p *Poller) revocationConfig(blocklist []string) (*string, error) {
	if len(blocklist) == 0 {
		return nil, nil
	}
	raw, err := os.ReadFile(p.nebulaConfigPath()) // #nosec G304 -- operator-controlled nebula config path from agent config, documented API contract
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	candidate, err := addToBlocklist(raw, blocklist)
	if err != nil || candidate == nil {
		return nil, err
	}
	if err := p.validateCandidateConfig(*candidate); err != nil {
		return nil, err
	}
	if err := p.ensureImportBackup(); err != nil {
		return nil, err
	}
	return candidate, nil
}

// addToBlocklist edits the YAML tree, so the rest of the config stays as the
// server or the operator wrote it. It returns nil when no entry is missing.
func addToBlocklist(raw []byte, fingerprints []string) (*string, error) {
	var document yaml.Node
	if err := yaml.Unmarshal(raw, &document); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if len(document.Content) == 0 {
		return nil, fmt.Errorf("parse config: empty document")
	}
	pki := mappingValue(document.Content[0], "pki")
	if pki == nil || pki.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("parse config: no pki section")
	}
	blocklist := mappingValue(pki, "blocklist")
	if blocklist == nil {
		key := &yaml.Node{}
		key.SetString("blocklist")
		blocklist = &yaml.Node{}
		pki.Content = append(pki.Content, key, blocklist)
	}
	if blocklist.Kind != yaml.SequenceNode {
		// Absent, or a key with no value.
		*blocklist = yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
	}

	missing := false
	for _, fingerprint := range fingerprints {
		if slices.ContainsFunc(blocklist.Content, func(entry *yaml.Node) bool { return entry.Value == fingerprint }) {
			continue
		}
		entry := &yaml.Node{}
		entry.SetString(fingerprint)
		blocklist.Content = append(blocklist.Content, entry)
		missing = true
	}
	if !missing {
		return nil, nil
	}
	edited, err := yaml.Marshal(&document)
	if err != nil {
		return nil, fmt.Errorf("encode config: %w", err)
	}
	config := string(edited)
	return &config, nil
}

func mappingValue(mapping *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == key {
			return mapping.Content[i+1]
		}
	}
	return nil
}
