package config_test

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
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

func TestDiscoverStopsAtRepositoryRoot(t *testing.T) {
	parent := t.TempDir()
	repo := filepath.Join(parent, "repo")
	nested := filepath.Join(repo, "sub")
	if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(nested, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(parent, "lok.yaml"), []byte("keyring: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	found, err := config.Discover(nested)
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if found != "" {
		t.Fatalf("Discover = %q, want no config above the repository root", found)
	}

	inRepo := filepath.Join(repo, ".lok.yaml")
	if err := os.WriteFile(inRepo, []byte("keyring: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if found, err = config.Discover(nested); err != nil || found != inRepo {
		t.Fatalf("Discover = %q, %v; want %q", found, err, inRepo)
	}
}

func TestLoadDiscoveredRejectsConfigWritableByOthers(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permissions")
	}
	path := filepath.Join(t.TempDir(), "lok.yaml")
	if err := os.WriteFile(path, []byte("keyring: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := config.LoadDiscovered(path); err != nil {
		t.Fatalf("LoadDiscovered owned 0600 file: %v", err)
	}
	for _, mode := range []os.FileMode{0o620, 0o602} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		if _, err := config.LoadDiscovered(path); err == nil {
			t.Fatalf("LoadDiscovered accepted mode %v", mode)
		}
	}
}

func TestDiscoverFilenamePrecedence(t *testing.T) {
	dir := t.TempDir()
	// Priority order defined in config.go: lok.yaml > .lok.yaml > lok.yml > .lok.yml.
	namesReverse := []string{".lok.yml", "lok.yml", ".lok.yaml", "lok.yaml"}
	for _, name := range namesReverse {
		candidate := filepath.Join(dir, name)
		if err := os.WriteFile(candidate, []byte("keyring: true\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := config.Discover(dir)
		if err != nil {
			t.Fatalf("Discover(%s): %v", name, err)
		}
		if got != candidate {
			t.Fatalf("Discover() = %q, want %q", got, candidate)
		}
	}
}

func TestLoadRejectsEmptyFilePathAndOversizedConfig(t *testing.T) {
	dir := t.TempDir()

	emptyFilePath := filepath.Join(dir, "empty-path.yaml")
	if err := os.WriteFile(emptyFilePath, []byte("files:\n  - path: \"\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := config.Load(emptyFilePath); err == nil {
		t.Fatalf("expected error when files[].path is empty")
	}

	oversized := filepath.Join(dir, "oversized.yaml")
	payload := strings.Repeat("#", (1<<20)+1)
	if err := os.WriteFile(oversized, []byte(payload), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := config.Load(oversized); err == nil {
		t.Fatalf("expected error when config exceeds 1 MiB")
	}
}

func TestDefaultsKeyringEnabledAndLoadErrors(t *testing.T) {
	def := config.Default()
	if def.Namespace != "default" || !def.KeyringEnabled() {
		t.Fatalf("unexpected Default(): %+v", def)
	}
	var nilCfg *config.Config
	if !nilCfg.KeyringEnabled() {
		t.Fatalf("(*Config)(nil).KeyringEnabled() = false, want true")
	}

	dir := t.TempDir()
	disabledPath := filepath.Join(dir, "disabled.yaml")
	if err := os.WriteFile(disabledPath, []byte("keyring: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(disabledPath)
	if err != nil || cfg.KeyringEnabled() {
		t.Fatalf("expected keyring: false loaded cleanly, got (%+v, %v)", cfg, err)
	}

	if _, err := config.Load(filepath.Join(dir, "missing.yaml")); err == nil {
		t.Fatalf("expected error for missing config file")
	}
	subDir := filepath.Join(dir, "as-dir")
	if err := os.MkdirAll(subDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := config.Load(subDir); err == nil {
		t.Fatalf("expected error loading directory as config")
	}

	badFileEntry := filepath.Join(dir, "bad-file-entry.yaml")
	if err := os.WriteFile(badFileEntry, []byte("files:\n  - [1, 2]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := config.Load(badFileEntry); err == nil {
		t.Fatalf("expected error for non-scalar/non-map files entry")
	}

	badListFiles := filepath.Join(dir, "bad-list.yaml")
	if err := os.WriteFile(badListFiles, []byte("files: \"not-a-list\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := config.Load(badListFiles); err == nil {
		t.Fatalf("expected error for invalid files list")
	}
}

func TestDiscoverStopsAtHomeDirectory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX HOME env test")
	}
	outer := t.TempDir()
	fakeHome := filepath.Join(outer, "home")
	nested := filepath.Join(fakeHome, "work", "proj")
	if err := os.MkdirAll(nested, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outer, "lok.yaml"), []byte("keyring: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", fakeHome)

	// Should stop at fakeHome and NOT pick up outer/lok.yaml.
	found, err := config.Discover(nested)
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if found != "" {
		t.Fatalf("Discover = %q, want empty when stopping at HOME", found)
	}

	// Config directly inside fakeHome IS discovered.
	homeCfg := filepath.Join(fakeHome, ".lok.yaml")
	if err := os.WriteFile(homeCfg, []byte("keyring: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	found, err = config.Discover(nested)
	if err != nil || found != homeCfg {
		t.Fatalf("Discover = (%q, %v), want %q", found, err, homeCfg)
	}
}
