package store_test

import (
	"testing"

	"github.com/MrZeack/lok/internal/secret"
	"github.com/MrZeack/lok/internal/store"
)

type fakeStore struct {
	name    string
	backend string
	data    map[string]string
}

func (f *fakeStore) Name() string    { return f.name }
func (f *fakeStore) Backend() string { return f.backend }

func (f *fakeStore) Get(key string) (secret.Secret, error) {
	v, ok := f.data[key]
	if !ok {
		return secret.Secret{}, store.ErrNotFound
	}
	envName, err := secret.ToEnvName(key)
	if err != nil {
		return secret.Secret{}, err
	}
	return secret.Secret{
		Entry: secret.Entry{Key: key, EnvName: envName, Source: f.name, Backend: f.backend},
		Value: v,
	}, nil
}

func (f *fakeStore) Set(key, value string) error {
	f.data[key] = value
	return nil
}

func (f *fakeStore) Delete(key string) error {
	if _, ok := f.data[key]; !ok {
		return store.ErrNotFound
	}
	delete(f.data, key)
	return nil
}

func (f *fakeStore) List() ([]secret.Entry, error) {
	entries := make([]secret.Entry, 0, len(f.data))
	for k := range f.data {
		envName, err := secret.ToEnvName(k)
		if err != nil {
			return nil, err
		}
		entries = append(entries, secret.Entry{Key: k, EnvName: envName, Source: f.name, Backend: f.backend})
	}
	return entries, nil
}

func (f *fakeStore) LoadAll() ([]secret.Secret, error) {
	out := make([]secret.Secret, 0, len(f.data))
	for k, v := range f.data {
		envName, err := secret.ToEnvName(k)
		if err != nil {
			return nil, err
		}
		out = append(out, secret.Secret{
			Entry: secret.Entry{Key: k, EnvName: envName, Source: f.name, Backend: f.backend},
			Value: v,
		})
	}
	return out, nil
}

func TestResolverMergesPrecedenceAndListsSafely(t *testing.T) {
	s1 := &fakeStore{
		name:    "file:.env",
		backend: "env",
		data: map[string]string{
			"DB_PASS": "from-env",
			"API_KEY": "env-api-key",
		},
	}
	s2 := &fakeStore{
		name:    "keyring:default",
		backend: "keyring",
		data: map[string]string{
			"db.pass":    "from-keyring",
			"STRIPE_KEY": "sk_test_1234567890",
		},
	}

	resolved, err := store.ResolveAll([]store.Store{s1, s2})
	if err != nil {
		t.Fatalf("ResolveAll error: %v", err)
	}
	byEnv := map[string]secret.Secret{}
	for _, s := range resolved {
		byEnv[s.EnvName] = s
	}

	if got := byEnv["DB_PASS"].Value; got != "from-keyring" {
		t.Fatalf("DB_PASS precedence = %q, want %q", got, "from-keyring")
	}
	if got := byEnv["API_KEY"].Value; got != "env-api-key" {
		t.Fatalf("API_KEY = %q, want %q", got, "env-api-key")
	}
	if got := byEnv["STRIPE_KEY"].Value; got != "sk_test_1234567890" {
		t.Fatalf("STRIPE_KEY = %q, want %q", got, "sk_test_1234567890")
	}

	entries, err := store.ListAll([]store.Store{s1, s2})
	if err != nil {
		t.Fatalf("ListAll error: %v", err)
	}
	if len(entries) != 4 {
		t.Fatalf("len(entries) = %d, want 4", len(entries))
	}
}
