package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"

	"github.com/MrZeack/lok/internal/secret"
)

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

// Discover walks upward from startDir looking for lok.yaml or .lok.yaml.
// Returns an empty string and nil error if no config file is found.
func Discover(startDir string) (string, error) {
	dir, err := filepath.Abs(startDir)
	if err != nil {
		return "", fmt.Errorf("resolve directory %q: %w", startDir, err)
	}
	for {
		for _, name := range configFileNames {
			candidate := filepath.Join(dir, name)
			info, err := os.Stat(candidate)
			if err == nil && !info.IsDir() {
				return candidate, nil
			}
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", nil
		}
		dir = parent
	}
}

// Load reads and strictly validates a lok.yaml config file.
func Load(path string) (*Config, error) {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve config path %q: %w", path, err)
	}
	data, err := os.ReadFile(absPath)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}

	cfg := &Config{
		Path:    absPath,
		BaseDir: filepath.Dir(absPath),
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
