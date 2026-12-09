package store

import (
	"errors"
	"sort"

	"github.com/MrZeack/lok/internal/secret"
)

var (
	// ErrNotFound indicates a secret key does not exist in a store.
	ErrNotFound = errors.New("secret not found")

	// ErrAlreadyExists indicates a secret key already exists when overwrite is disabled.
	ErrAlreadyExists = errors.New("secret already exists")
)

// Store is the unified abstraction for both OS keyring and file-based secret sources.
type Store interface {
	Name() string
	Backend() string
	Get(key string) (secret.Secret, error)
	Set(key, value string) error
	Delete(key string) error
	List() ([]secret.Entry, error)
	LoadAll() ([]secret.Secret, error)
}

// ResolveAll loads secrets from stores in order. Later stores override earlier ones
// when two secrets normalize to the same environment variable name.
func ResolveAll(stores []Store) ([]secret.Secret, error) {
	merged := make(map[string]secret.Secret)
	for _, s := range stores {
		items, err := s.LoadAll()
		if err != nil {
			return nil, err
		}
		for _, item := range items {
			merged[item.EnvName] = item
		}
	}

	out := make([]secret.Secret, 0, len(merged))
	for _, sec := range merged {
		out = append(out, sec)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].EnvName < out[j].EnvName
	})
	return out, nil
}

// ListAll collects secret metadata from stores without loading secret values.
func ListAll(stores []Store) ([]secret.Entry, error) {
	var all []secret.Entry
	for _, s := range stores {
		entries, err := s.List()
		if err != nil {
			return nil, err
		}
		all = append(all, entries...)
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].Source != all[j].Source {
			return all[i].Source < all[j].Source
		}
		return all[i].Key < all[j].Key
	})
	return all, nil
}
