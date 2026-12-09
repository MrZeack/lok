package config_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/MrZeack/lok/internal/config"
)

func TestLoadAndDiscoverProjectConfig(t *testing.T) {
	root := t.TempDir()
	nested := filepath.Join(root, "apps", "api")
	if err := os.MkdirAll(nested, 0o755); err != nil {
		t.Fatal(err)
	}

	cfgYAML := `namespace: my-project
keyring: true
files:
  - .env
  - path: config/secrets.yaml
    format: yaml
    optional: true
    include:
      - db.*
    exclude:
      - db.host
`
	cfgPath := filepath.Join(root, "lok.yaml")
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	found, err := config.Discover(nested)
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if found != cfgPath {
		t.Fatalf("Discover = %q, want %q", found, cfgPath)
	}

	cfg, err := config.Load(found)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Namespace != "my-project" {
		t.Fatalf("Namespace = %q, want my-project", cfg.Namespace)
	}
	if !cfg.KeyringEnabled() {
		t.Fatalf("expected keyring enabled")
	}
	if len(cfg.Files) != 2 {
		t.Fatalf("len(Files) = %d, want 2", len(cfg.Files))
	}
	if cfg.Files[0].ResolvedPath != filepath.Join(root, ".env") {
		t.Fatalf("Files[0].ResolvedPath = %q", cfg.Files[0].ResolvedPath)
	}
	if cfg.Files[1].ResolvedPath != filepath.Join(root, "config", "secrets.yaml") || !cfg.Files[1].Optional {
		t.Fatalf("Files[1] = %+v", cfg.Files[1])
	}
}

func TestLoadConfigDefaultsAndValidation(t *testing.T) {
	dir := t.TempDir()

	// Empty config file gets sensible defaults.
	emptyPath := filepath.Join(dir, ".lok.yaml")
	if err := os.WriteFile(emptyPath, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(emptyPath)
	if err != nil {
		t.Fatalf("Load empty: %v", err)
	}
	if cfg.Namespace != "default" || !cfg.KeyringEnabled() {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}

	// Invalid namespace fails validation.
	badNS := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(badNS, []byte("namespace: bad/ns\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := config.Load(badNS); err == nil {
		t.Fatalf("expected validation error for bad namespace")
	}

	// Unknown YAML field rejected strictly.
	unknownField := filepath.Join(dir, "unknown.yaml")
	if err := os.WriteFile(unknownField, []byte("typo_key: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := config.Load(unknownField); err == nil {
		t.Fatalf("expected error for unknown config field")
	}
}
