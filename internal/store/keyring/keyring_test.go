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

type failingProvider struct {
	inner   *keyring.MemoryProvider
	failGet func(service, account string) error
	failSet func(service, account string) error
	failDel func(service, account string) error
}

func (f *failingProvider) Get(service, account string) (string, error) {
	if f.failGet != nil {
		if err := f.failGet(service, account); err != nil {
			return "", err
		}
	}
	return f.inner.Get(service, account)
}

func (f *failingProvider) Set(service, account, value string) error {
	if f.failSet != nil {
		if err := f.failSet(service, account); err != nil {
			return err
		}
	}
	return f.inner.Set(service, account, value)
}

func (f *failingProvider) Delete(service, account string) error {
	if f.failDel != nil {
		if err := f.failDel(service, account); err != nil {
			return err
		}
	}
	return f.inner.Delete(service, account)
}

func TestKeyringProviderErrorsAndEdgeCases(t *testing.T) {
	mem := keyring.NewMemoryProvider()

	// MemoryProvider Get/Delete on missing service.
	if _, err := mem.Get("lok:nonexistent", "K"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("MemoryProvider.Get missing service = %v, want ErrNotFound", err)
	}
	if err := mem.Delete("lok:nonexistent", "K"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("MemoryProvider.Delete missing service = %v, want ErrNotFound", err)
	}

	ks, err := keyring.New("edge", mem)
	if err != nil {
		t.Fatal(err)
	}
	// Key validation on Get/Delete.
	if _, err := ks.Get("bad..key"); err == nil {
		t.Fatalf("expected validation error on Get")
	}
	if err := ks.Delete("bad..key"); err == nil {
		t.Fatalf("expected validation error on Delete")
	}

	// Updating an existing key with the same length keeps index intact.
	if err := ks.Set("SAME_LEN", "value_123456"); err != nil {
		t.Fatal(err)
	}
	if err := ks.Set("SAME_LEN", "other_654321"); err != nil {
		t.Fatal(err)
	}
	got, err := ks.Get("SAME_LEN")
	if err != nil || got.Value != "other_654321" {
		t.Fatalf("got = (%+v, %v)", got, err)
	}

	// Legacy index migration skips stale deleted key and tolerates empty migrated list.
	if err := mem.Set("lok:edge-legacy", secret.ReservedIndexKey, `["GONE_KEY","KEEP_KEY"]`); err != nil {
		t.Fatal(err)
	}
	if err := mem.Set("lok:edge-legacy", "KEEP_KEY", "kept_secret_val"); err != nil {
		t.Fatal(err)
	}
	legacyStore, err := keyring.New("edge-legacy", mem)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := legacyStore.List()
	if err != nil || len(entries) != 1 || entries[0].Key != "KEEP_KEY" {
		t.Fatalf("legacy List with stale key = (%+v, %v)", entries, err)
	}

	// Failing provider surfaces errors across Get, Set, Delete, List, LoadAll, and writeIndex.
	ioErr := errors.New("keyring backend unavailable")
	fp := &failingProvider{
		inner:   keyring.NewMemoryProvider(),
		failGet: func(string, string) error { return ioErr },
		failSet: func(string, string) error { return ioErr },
		failDel: func(string, string) error { return ioErr },
	}
	fks, err := keyring.New("fail", fp)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fks.Get("K"); !errors.Is(err, ioErr) {
		t.Fatalf("Get error = %v, want %v", err, ioErr)
	}
	if err := fks.Set("K", "v"); !errors.Is(err, ioErr) {
		t.Fatalf("Set error = %v, want %v", err, ioErr)
	}
	if err := fks.Delete("K"); !errors.Is(err, ioErr) {
		t.Fatalf("Delete error = %v, want %v", err, ioErr)
	}
	if _, err := fks.List(); !errors.Is(err, ioErr) {
		t.Fatalf("List error = %v, want %v", err, ioErr)
	}
	if _, err := fks.LoadAll(); !errors.Is(err, ioErr) {
		t.Fatalf("LoadAll error = %v, want %v", err, ioErr)
	}

	// Fail specifically when writing the index after storing value.
	fpIdx := &failingProvider{
		inner: keyring.NewMemoryProvider(),
		failSet: func(_ string, acct string) error {
			if acct == secret.ReservedIndexKey {
				return ioErr
			}
			return nil
		},
	}
	fksIdx, _ := keyring.New("failidx", fpIdx)
	if err := fksIdx.Set("K", "val"); !errors.Is(err, ioErr) {
		t.Fatalf("Set index write error = %v, want %v", err, ioErr)
	}

	// Fail reading secret value during LoadAll and during legacy index migration.
	fpVal := &failingProvider{
		inner: keyring.NewMemoryProvider(),
		failGet: func(_ string, acct string) error {
			if acct != secret.ReservedIndexKey {
				return ioErr
			}
			return nil
		},
	}
	_ = fpVal.inner.Set("lok:failval", secret.ReservedIndexKey, `[{"key":"K","length":3}]`)
	fksVal, _ := keyring.New("failval", fpVal)
	if _, err := fksVal.LoadAll(); !errors.Is(err, ioErr) {
		t.Fatalf("LoadAll value read error = %v, want %v", err, ioErr)
	}
	_ = fpVal.inner.Set("lok:failval", secret.ReservedIndexKey, `["K"]`)
	if _, err := fksVal.List(); !errors.Is(err, ioErr) {
		t.Fatalf("legacy List value read error = %v, want %v", err, ioErr)
	}
}
