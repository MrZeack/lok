package keyring_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/MrZeack/lok/internal/secret"
	"github.com/MrZeack/lok/internal/store"
	"github.com/MrZeack/lok/internal/store/keyring"
)

type spyProvider struct {
	inner    *keyring.MemoryProvider
	getCalls []string
}

func (s *spyProvider) Get(service, account string) (string, error) {
	s.getCalls = append(s.getCalls, service+"/"+account)
	return s.inner.Get(service, account)
}

func (s *spyProvider) Set(service, account, value string) error {
	return s.inner.Set(service, account, value)
}

func (s *spyProvider) Delete(service, account string) error {
	return s.inner.Delete(service, account)
}

func TestKeyringStoreCRUDAndNamespaceIsolation(t *testing.T) {
	mem := keyring.NewMemoryProvider()

	prod, err := keyring.New("prod", mem)
	if err != nil {
		t.Fatalf("New prod: %v", err)
	}
	dev, err := keyring.New("dev", mem)
	if err != nil {
		t.Fatalf("New dev: %v", err)
	}

	if err := prod.Set("API_KEY", "prod_secret_value_12345"); err != nil {
		t.Fatalf("prod Set: %v", err)
	}
	if err := prod.Set("db.password", "prod_db_pass_9999"); err != nil {
		t.Fatalf("prod Set nested: %v", err)
	}
	if err := dev.Set("API_KEY", "dev_secret_value_67890"); err != nil {
		t.Fatalf("dev Set: %v", err)
	}

	gotProd, err := prod.Get("API_KEY")
	if err != nil || gotProd.Value != "prod_secret_value_12345" || gotProd.EnvName != "API_KEY" {
		t.Fatalf("prod Get = (%+v, %v)", gotProd, err)
	}
	gotDev, err := dev.Get("API_KEY")
	if err != nil || gotDev.Value != "dev_secret_value_67890" {
		t.Fatalf("dev Get = (%+v, %v)", gotDev, err)
	}

	// Ensure raw index entry never contains any secret values.
	rawIndex, err := mem.Get("lok:prod", secret.ReservedIndexKey)
	if err != nil {
		t.Fatalf("read index: %v", err)
	}
	if strings.Contains(rawIndex, "prod_secret_value_12345") || strings.Contains(rawIndex, "prod_db_pass_9999") {
		t.Fatalf("index leaked secret value: %s", rawIndex)
	}

	all, err := prod.LoadAll()
	if err != nil {
		t.Fatalf("LoadAll: %v", err)
	}
	if len(all) != 2 {
		t.Fatalf("len(LoadAll) = %d, want 2", len(all))
	}

	if err := prod.Delete("API_KEY"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := prod.Get("API_KEY"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected ErrNotFound after delete, got %v", err)
	}
	if err := prod.Delete("API_KEY"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected ErrNotFound deleting missing key, got %v", err)
	}
}

func TestKeyringListNeverReadsSecretValues(t *testing.T) {
	spy := &spyProvider{inner: keyring.NewMemoryProvider()}
	ks, err := keyring.New("default", spy)
	if err != nil {
		t.Fatal(err)
	}
	if err := ks.Set("OPENAI_API_KEY", "sk_test_never_read_during_list"); err != nil {
		t.Fatal(err)
	}
	spy.getCalls = nil

	entries, err := ks.List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(entries) != 1 || entries[0].Key != "OPENAI_API_KEY" || entries[0].EnvName != "OPENAI_API_KEY" {
		t.Fatalf("unexpected entries: %+v", entries)
	}
	if entries[0].Length != len("sk_test_never_read_during_list") {
		t.Fatalf("entry Length = %d, want %d", entries[0].Length, len("sk_test_never_read_during_list"))
	}
	for _, call := range spy.getCalls {
		if !strings.HasSuffix(call, "/"+secret.ReservedIndexKey) {
			t.Fatalf("List() touched secret value entry %q instead of only index", call)
		}
	}

	// Overwriting an existing key updates its recorded length in the index.
	if err := ks.Set("OPENAI_API_KEY", "short_val"); err != nil {
		t.Fatal(err)
	}
	entries, err = ks.List()
	if err != nil {
		t.Fatalf("List after overwrite: %v", err)
	}
	if len(entries) != 1 || entries[0].Length != len("short_val") {
		t.Fatalf("updated Length = %d, want %d", entries[0].Length, len("short_val"))
	}
}

func TestKeyringHandlesStaleIndexAndValidation(t *testing.T) {
	mem := keyring.NewMemoryProvider()
	ks, err := keyring.New("app", mem)
	if err != nil {
		t.Fatal(err)
	}
	if err := ks.Set("STALE_KEY", "val_12345678"); err != nil {
		t.Fatal(err)
	}
	if err := ks.Set("LIVE_KEY", "live_val_9876"); err != nil {
		t.Fatal(err)
	}
	// Simulate external deletion directly from OS keychain.
	if err := mem.Delete("lok:app", "STALE_KEY"); err != nil {
		t.Fatal(err)
	}

	all, err := ks.LoadAll()
	if err != nil {
		t.Fatalf("LoadAll with stale index entry: %v", err)
	}
	if len(all) != 1 || all[0].Key != "LIVE_KEY" {
		t.Fatalf("LoadAll = %+v, want only LIVE_KEY", all)
	}

	if _, err := keyring.New("bad/namespace", mem); err == nil {
		t.Fatalf("expected error for invalid namespace")
	}
	if err := ks.Set(secret.ReservedIndexKey, "hack"); err == nil {
		t.Fatalf("expected error for reserved index key")
	}
}

func TestKeyringDeletesEmptyIndexAndDefaultsNamespace(t *testing.T) {
	mem := keyring.NewMemoryProvider()
	ks, err := keyring.New("", mem)
	if err != nil {
		t.Fatal(err)
	}
	if ks.Name() != "keyring:default" || ks.Backend() != "keyring" {
		t.Fatalf("unexpected Name/Backend: %q / %q", ks.Name(), ks.Backend())
	}

	if err := ks.Set("ONLY_KEY", "secret_val_123456"); err != nil {
		t.Fatal(err)
	}
	if err := ks.Delete("ONLY_KEY"); err != nil {
		t.Fatal(err)
	}
	// Index should be removed cleanly when empty.
	if _, err := mem.Get("lok:default", secret.ReservedIndexKey); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected index entry deleted when empty, got %v", err)
	}
	if entries, err := ks.List(); err != nil || len(entries) != 0 {
		t.Fatalf("expected empty List after deleting last key, got (%+v, %v)", entries, err)
	}

	// Legacy string-slice index (from v0.1/v0.2) resolves real length and migrates cleanly.
	if err := mem.Set("lok:default", "LEGACY_KEY", "legacy_secret_value"); err != nil {
		t.Fatal(err)
	}
	if err := mem.Set("lok:default", secret.ReservedIndexKey, `["LEGACY_KEY"]`); err != nil {
		t.Fatal(err)
	}
	entries, err := ks.List()
	if err != nil {
		t.Fatalf("List legacy index: %v", err)
	}
	if len(entries) != 1 || entries[0].Key != "LEGACY_KEY" || entries[0].Length != len("legacy_secret_value") {
		t.Fatalf("legacy List = %+v, want length %d", entries, len("legacy_secret_value"))
	}
	// Migrated index now contains length metadata without the secret value.
	migratedRaw, err := mem.Get("lok:default", secret.ReservedIndexKey)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(migratedRaw, "legacy_secret_value") || !strings.Contains(migratedRaw, `"length":19`) {
		t.Fatalf("unexpected migrated index: %s", migratedRaw)
	}

	// Corrupt index surfaces a clear error.
	if err := mem.Set("lok:default", secret.ReservedIndexKey, "{invalid-json"); err != nil {
		t.Fatal(err)
	}
	if _, err := ks.List(); err == nil {
		t.Fatalf("expected error on corrupt index")
	}
}
