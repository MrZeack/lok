package config_test

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/MrZeack/lok/internal/config"
)

func TestLoadRecordsDigestOfParsedBytes(t *testing.T) {
	dir := t.TempDir()
	content := []byte("namespace: proj\n")
	path := filepath.Join(dir, "lok.yaml")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadDiscovered(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(content)
	if cfg.Digest != hex.EncodeToString(sum[:]) {
		t.Fatalf("Digest = %q, want sha256 of file", cfg.Digest)
	}
}

func TestAllowListApprovesExactPathAndContent(t *testing.T) {
	list := config.AllowList{Path: filepath.Join(t.TempDir(), "lok", "allowed.json")}
	cfgPath := filepath.Join(t.TempDir(), "lok.yaml")

	if ok, err := list.IsAllowed(cfgPath, "aaaa"); err != nil || ok {
		t.Fatalf("empty list: IsAllowed = %v, %v; want false, nil", ok, err)
	}
	if err := list.Allow(cfgPath, "aaaa"); err != nil {
		t.Fatal(err)
	}
	if ok, err := list.IsAllowed(cfgPath, "aaaa"); err != nil || !ok {
		t.Fatalf("after Allow: IsAllowed = %v, %v; want true, nil", ok, err)
	}
	if ok, _ := list.IsAllowed(cfgPath, "bbbb"); ok {
		t.Fatalf("changed content must need a new approval")
	}
	if ok, _ := list.IsAllowed(filepath.Join(t.TempDir(), "lok.yaml"), "aaaa"); ok {
		t.Fatalf("same content at another path must need its own approval")
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(list.Path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("allow list mode = %v, want 0600", info.Mode().Perm())
		}
		dirInfo, err := os.Stat(filepath.Dir(list.Path))
		if err != nil {
			t.Fatal(err)
		}
		if dirInfo.Mode().Perm() != 0o700 {
			t.Fatalf("allow list dir mode = %v, want 0700", dirInfo.Mode().Perm())
		}
	}

	if err := list.Revoke(cfgPath); err != nil {
		t.Fatal(err)
	}
	if ok, _ := list.IsAllowed(cfgPath, "aaaa"); ok {
		t.Fatalf("revoked config still allowed")
	}
}

func TestAllowListRejectsCorruptFileAndRelativePaths(t *testing.T) {
	path := filepath.Join(t.TempDir(), "allowed.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	list := config.AllowList{Path: path}
	if _, err := list.IsAllowed("/x/lok.yaml", "aaaa"); err == nil {
		t.Fatalf("expected error for corrupt allow list")
	}
	if err := (config.AllowList{Path: filepath.Join(t.TempDir(), "a.json")}).Allow("rel/lok.yaml", "aaaa"); err == nil {
		t.Fatalf("expected error for relative config path")
	}
}

func TestDefaultAllowListPathIsUnderUserConfigDir(t *testing.T) {
	base, err := os.UserConfigDir()
	if err != nil {
		t.Skip("no user config dir")
	}
	got, err := config.DefaultAllowListPath()
	if err != nil {
		t.Fatal(err)
	}
	if got != filepath.Join(base, "lok", "allowed.json") {
		t.Fatalf("DefaultAllowListPath = %q", got)
	}
}

func TestAllowListErrorPaths(t *testing.T) {
	dir := t.TempDir()
	wrongVersion := filepath.Join(dir, "v2.json")
	if err := os.WriteFile(wrongVersion, []byte(`{"version":2,"allowed":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := (config.AllowList{Path: wrongVersion}).IsAllowed("/x/lok.yaml", "aaaa"); err == nil {
		t.Fatalf("expected error for unsupported allow list version")
	}
	nullMap := filepath.Join(dir, "null.json")
	if err := os.WriteFile(nullMap, []byte(`{"version":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if ok, err := (config.AllowList{Path: nullMap}).IsAllowed("/x/lok.yaml", ""); err != nil || ok {
		t.Fatalf("empty digest must never be allowed: %v %v", ok, err)
	}
	list := config.AllowList{Path: filepath.Join(dir, "a.json")}
	if err := list.Allow("/x/lok.yaml", ""); err == nil {
		t.Fatalf("expected error for empty digest")
	}
	if err := list.Revoke("/never/allowed/lok.yaml"); err != nil {
		t.Fatalf("revoking an unknown path should be a no-op: %v", err)
	}
	big := filepath.Join(dir, "big.json")
	if err := os.WriteFile(big, make([]byte, 1<<20+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := (config.AllowList{Path: big}).IsAllowed("/x/lok.yaml", "aaaa"); err == nil {
		t.Fatalf("expected error for oversized allow list")
	}
	if err := (config.AllowList{Path: dir}).Allow("/x/lok.yaml", "aaaa"); err == nil {
		t.Fatalf("expected error when the allow list path is a directory")
	}
	blocker := filepath.Join(dir, "file")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := (config.AllowList{Path: filepath.Join(blocker, "sub", "a.json")}).Allow("/x/lok.yaml", "aaaa"); err == nil {
		t.Fatalf("expected error when the allow list directory cannot be created")
	}
}
