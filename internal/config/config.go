package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"

	"github.com/MrZeack/lok/internal/secret"
)

const maxConfigBytes = 1 << 20

var configFileNames = []string{"lok.yaml", ".lok.yaml", "lok.yml", ".lok.yml"}

// FileSource declares a file-based secret source in lok.yaml.
type FileSource struct {
	Path         string   `yaml:"path"`
	Format       string   `yaml:"format,omitempty"`
	Optional     bool     `yaml:"optional,omitempty"`
	Include      []string `yaml:"include,omitempty"`
	Exclude      []string `yaml:"exclude,omitempty"`
	ResolvedPath string   `yaml:"-"`
}

// UnmarshalYAML accepts either a plain path string or a full FileSource mapping.
func (f *FileSource) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind == yaml.ScalarNode {
		var p string
		if err := node.Decode(&p); err != nil {
			return err
		}
		f.Path = p
		return nil
	}
	type plain FileSource
	var p plain
	if err := node.Decode(&p); err != nil {
		return err
	}
	*f = FileSource(p)
	return nil
}

// Config holds validated project configuration loaded from lok.yaml.
type Config struct {
	Namespace string       `yaml:"namespace,omitempty"`
	Keyring   *bool        `yaml:"keyring,omitempty"`
	Files     []FileSource `yaml:"files,omitempty"`
	Path      string       `yaml:"-"`
	BaseDir   string       `yaml:"-"`
	// Digest is the hex SHA-256 of the exact bytes parsed, for AllowList checks.
	Digest string `yaml:"-"`
}

// Default returns the default configuration when no lok.yaml exists.
func Default() *Config {
	enabled := true
	return &Config{
		Namespace: secret.DefaultNamespace,
		Keyring:   &enabled,
	}
}

// KeyringEnabled reports whether the OS keyring backend is enabled.
func (c *Config) KeyringEnabled() bool {
	if c == nil || c.Keyring == nil {
		return true
	}
	return *c.Keyring
}

// Discover walks upward from startDir looking for lok.yaml or .lok.yaml, stopping at the
// repository root (a directory containing .git) or the user's home directory.
// Returns an empty string and nil error if no config file is found.
func Discover(startDir string) (string, error) {
	dir, err := filepath.Abs(startDir)
	if err != nil {
		return "", fmt.Errorf("resolve directory %q: %w", startDir, err)
	}
	home, _ := os.UserHomeDir()
	for {
		for _, name := range configFileNames {
			candidate := filepath.Join(dir, name)
			info, err := os.Stat(candidate)
			if err == nil && !info.IsDir() {
				return candidate, nil
			}
		}
		if _, err := os.Lstat(filepath.Join(dir, ".git")); err == nil {
			return "", nil
		}
		parent := filepath.Dir(dir)
		if parent == dir || (home != "" && dir == filepath.Clean(home)) {
			return "", nil
		}
		dir = parent
	}
}

// Load reads and strictly validates a lok.yaml config file chosen explicitly by the user.
func Load(path string) (*Config, error) {
	return load(path, false)
}

// LoadDiscovered is Load for an auto-discovered file: it also requires the file to be owned
// by the current user and not writable by group or others.
func LoadDiscovered(path string) (*Config, error) {
	return load(path, true)
}

func load(path string, requireTrusted bool) (*Config, error) {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve config path %q: %w", path, err)
	}
	data, err := readConfigFile(absPath, requireTrusted)
	if err != nil {
		return nil, err
	}

	sum := sha256.Sum256(data)
	cfg := &Config{
		Path:    absPath,
		BaseDir: filepath.Dir(absPath),
		Digest:  hex.EncodeToString(sum[:]),
	}

	if len(bytes.TrimSpace(data)) > 0 {
		dec := yaml.NewDecoder(bytes.NewReader(data))
		dec.KnownFields(true)
		if err := dec.Decode(cfg); err != nil && !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("parse config %q: %w", path, err)
		}
	}

	if cfg.Namespace == "" {
		cfg.Namespace = secret.DefaultNamespace
	}
	if err := secret.ValidateNamespace(cfg.Namespace); err != nil {
		return nil, fmt.Errorf("config %q: %w", path, err)
	}
	if cfg.Keyring == nil {
		enabled := true
		cfg.Keyring = &enabled
	}

	for i := range cfg.Files {
		if cfg.Files[i].Path == "" {
			return nil, fmt.Errorf("config %q: files[%d].path cannot be empty", path, i)
		}
		p := cfg.Files[i].Path
		if !filepath.IsAbs(p) {
			p = filepath.Join(cfg.BaseDir, p)
		}
		cfg.Files[i].ResolvedPath = filepath.Clean(p)
	}

	return cfg, nil
}

func readConfigFile(path string, requireTrusted bool) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // the user chose this path (-c or discovery); trust checks follow
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}
	defer func() { _ = f.Close() }() // read-only: a close error cannot lose data

	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat config %q: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("config %q is not a regular file", path)
	}
	if requireTrusted {
		if err := checkTrusted(path, f, info); err != nil {
			return nil, err
		}
	}

	data, err := io.ReadAll(io.LimitReader(f, maxConfigBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}
	if len(data) > maxConfigBytes {
		return nil, fmt.Errorf("config %q exceeds %d bytes", path, maxConfigBytes)
	}
	return data, nil
}
