package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const allowListVersion = 1

// AllowList records the discovered lok.yaml files the user approved, keyed by absolute
// path and bound to the SHA-256 of their content: any edit needs a new approval.
type AllowList struct {
	Path string
}

type allowFile struct {
	Version int               `json:"version"`
	Allowed map[string]string `json:"allowed"`
}

// DefaultAllowListPath returns <user config dir>/lok/allowed.json.
func DefaultAllowListPath() (string, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("locate user config directory: %w", err)
	}
	return filepath.Join(base, "lok", "allowed.json"), nil
}

// IsAllowed reports whether configPath was approved with exactly this content digest.
func (a AllowList) IsAllowed(configPath, digest string) (bool, error) {
	data, err := a.read()
	if err != nil {
		return false, err
	}
	return digest != "" && data.Allowed[configPath] == digest, nil
}

// Allow approves configPath with the given content digest.
func (a AllowList) Allow(configPath, digest string) error {
	if !filepath.IsAbs(configPath) {
		return fmt.Errorf("config path %q must be absolute", configPath)
	}
	if digest == "" {
		return errors.New("config digest cannot be empty")
	}
	data, err := a.read()
	if err != nil {
		return err
	}
	data.Allowed[configPath] = digest
	return a.write(data)
}

// Revoke removes any approval of configPath.
func (a AllowList) Revoke(configPath string) error {
	data, err := a.read()
	if err != nil {
		return err
	}
	if _, ok := data.Allowed[configPath]; !ok {
		return nil
	}
	delete(data.Allowed, configPath)
	return a.write(data)
}

func (a AllowList) read() (allowFile, error) {
	empty := allowFile{Version: allowListVersion, Allowed: map[string]string{}}
	f, err := os.Open(a.Path)
	if errors.Is(err, os.ErrNotExist) {
		return empty, nil
	}
	if err != nil {
		return empty, fmt.Errorf("read allow list %q: %w", a.Path, err)
	}
	defer func() { _ = f.Close() }() // read-only: a close error cannot lose data
	raw, err := io.ReadAll(io.LimitReader(f, maxConfigBytes+1))
	if err != nil {
		return empty, fmt.Errorf("read allow list %q: %w", a.Path, err)
	}
	if len(raw) > maxConfigBytes {
		return empty, fmt.Errorf("allow list %q exceeds %d bytes", a.Path, maxConfigBytes)
	}
	var data allowFile
	if err := json.Unmarshal(raw, &data); err != nil {
		return empty, fmt.Errorf("decode allow list %q: %w", a.Path, err)
	}
	if data.Version != allowListVersion {
		return empty, fmt.Errorf("allow list %q has unsupported version %d", a.Path, data.Version)
	}
	if data.Allowed == nil {
		data.Allowed = map[string]string{}
	}
	return data, nil
}

func (a AllowList) write(data allowFile) error {
	dir := filepath.Dir(a.Path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create %q: %w", dir, err)
	}
	encoded, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return fmt.Errorf("encode allow list: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".allowed-*.json")
	if err != nil {
		return fmt.Errorf("write allow list: %w", err)
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write allow list: %w", err)
	}
	if _, err := tmp.Write(append(encoded, '\n')); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write allow list: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("write allow list: %w", err)
	}
	if err := os.Rename(tmpPath, a.Path); err != nil {
		return fmt.Errorf("write allow list: %w", err)
	}
	return nil
}
