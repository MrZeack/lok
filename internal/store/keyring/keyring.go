package keyring

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"

	gokeyring "github.com/zalando/go-keyring"

	"github.com/MrZeack/lok/internal/secret"
	"github.com/MrZeack/lok/internal/store"
)

const servicePrefix = "lok:"

// Provider abstracts OS-native keyring operations (macOS Keychain, Linux Secret Service, Windows Credential Manager).
type Provider interface {
	Get(service, account string) (string, error)
	Set(service, account, value string) error
	Delete(service, account string) error
}

// SystemProvider uses the OS-native keyring via zalando/go-keyring (pure Go, CGO_ENABLED=0).
type SystemProvider struct{}

func (SystemProvider) Get(service, account string) (string, error) {
	val, err := gokeyring.Get(service, account)
	if errors.Is(err, gokeyring.ErrNotFound) {
		return "", store.ErrNotFound
	}
	return val, err
}

func (SystemProvider) Set(service, account, value string) error {
	return gokeyring.Set(service, account, value)
}

func (SystemProvider) Delete(service, account string) error {
	err := gokeyring.Delete(service, account)
	if errors.Is(err, gokeyring.ErrNotFound) {
		return store.ErrNotFound
	}
	return err
}

// MemoryProvider is an in-memory Provider for deterministic unit and CLI tests.
type MemoryProvider struct {
	mu   sync.RWMutex
	data map[string]map[string]string
}

// NewMemoryProvider constructs an empty in-memory keyring provider.
func NewMemoryProvider() *MemoryProvider {
	return &MemoryProvider{
		data: make(map[string]map[string]string),
	}
}

func (m *MemoryProvider) Get(service, account string) (string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	svc, ok := m.data[service]
	if !ok {
		return "", store.ErrNotFound
	}
	val, ok := svc[account]
	if !ok {
		return "", store.ErrNotFound
	}
	return val, nil
}

func (m *MemoryProvider) Set(service, account, value string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	svc, ok := m.data[service]
	if !ok {
		svc = make(map[string]string)
		m.data[service] = svc
	}
	svc[account] = value
	return nil
}

func (m *MemoryProvider) Delete(service, account string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	svc, ok := m.data[service]
	if !ok {
		return store.ErrNotFound
	}
	if _, exists := svc[account]; !exists {
		return store.ErrNotFound
	}
	delete(svc, account)
	return nil
}

// Store implements store.Store backed by the OS keyring with a namespaced key index.
type Store struct {
	namespace string
	service   string
	provider  Provider
}

// New creates a namespaced keyring store. If provider is nil, SystemProvider is used.
func New(namespace string, provider Provider) (*Store, error) {
	if namespace == "" {
		namespace = secret.DefaultNamespace
	}
	if err := secret.ValidateNamespace(namespace); err != nil {
		return nil, err
	}
	if provider == nil {
		provider = SystemProvider{}
	}
	return &Store{
		namespace: namespace,
		service:   servicePrefix + namespace,
		provider:  provider,
	}, nil
}

func (s *Store) Name() string    { return "keyring:" + s.namespace }
func (s *Store) Backend() string { return "keyring" }

func (s *Store) Get(key string) (secret.Secret, error) {
	if err := secret.ValidateKey(key); err != nil {
		return secret.Secret{}, err
	}
	val, err := s.provider.Get(s.service, key)
	if err != nil {
		return secret.Secret{}, err
	}
	envName, err := secret.ToEnvName(key)
	if err != nil {
		return secret.Secret{}, err
	}
	return secret.Secret{
		Entry: secret.Entry{
			Key:     key,
			EnvName: envName,
			Source:  s.Name(),
			Backend: s.Backend(),
		},
		Value: val,
	}, nil
}

func (s *Store) Set(key, value string) error {
	if err := secret.ValidateKey(key); err != nil {
		return err
	}
	if err := s.provider.Set(s.service, key, value); err != nil {
		return fmt.Errorf("store %q in keyring (%s): %w", key, s.namespace, err)
	}
	keys, err := s.readIndex()
	if err != nil {
		return err
	}
	if !containsString(keys, key) {
		keys = append(keys, key)
		sort.Strings(keys)
		if err := s.writeIndex(keys); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) Delete(key string) error {
	if err := secret.ValidateKey(key); err != nil {
		return err
	}
	if err := s.provider.Delete(s.service, key); err != nil {
		return err
	}
	keys, err := s.readIndex()
	if err != nil {
		return err
	}
	filtered := make([]string, 0, len(keys))
	changed := false
	for _, k := range keys {
		if k == key {
			changed = true
			continue
		}
		filtered = append(filtered, k)
	}
	if changed {
		if err := s.writeIndex(filtered); err != nil {
			return err
		}
	}
	return nil
}

// List reads only the key-name index and never reads secret values from the keyring.
func (s *Store) List() ([]secret.Entry, error) {
	keys, err := s.readIndex()
	if err != nil {
		return nil, err
	}
	entries := make([]secret.Entry, 0, len(keys))
	for _, key := range keys {
		envName, err := secret.ToEnvName(key)
		if err != nil {
			continue
		}
		entries = append(entries, secret.Entry{
			Key:     key,
			EnvName: envName,
			Source:  s.Name(),
			Backend: s.Backend(),
		})
	}
	return entries, nil
}

func (s *Store) LoadAll() ([]secret.Secret, error) {
	keys, err := s.readIndex()
	if err != nil {
		return nil, err
	}
	out := make([]secret.Secret, 0, len(keys))
	for _, key := range keys {
		sec, err := s.Get(key)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		out = append(out, sec)
	}
	return out, nil
}

func (s *Store) readIndex() ([]string, error) {
	raw, err := s.provider.Get(s.service, secret.ReservedIndexKey)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read keyring index (%s): %w", s.namespace, err)
	}
	var keys []string
	if err := json.Unmarshal([]byte(raw), &keys); err != nil {
		return nil, fmt.Errorf("decode keyring index (%s): %w", s.namespace, err)
	}
	sort.Strings(keys)
	return keys, nil
}

func (s *Store) writeIndex(keys []string) error {
	if len(keys) == 0 {
		err := s.provider.Delete(s.service, secret.ReservedIndexKey)
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		return err
	}
	encoded, err := json.Marshal(keys)
	if err != nil {
		return fmt.Errorf("encode keyring index (%s): %w", s.namespace, err)
	}
	if err := s.provider.Set(s.service, secret.ReservedIndexKey, string(encoded)); err != nil {
		return fmt.Errorf("write keyring index (%s): %w", s.namespace, err)
	}
	return nil
}

func containsString(list []string, target string) bool {
	for _, item := range list {
		if item == target {
			return true
		}
	}
	return false
}
