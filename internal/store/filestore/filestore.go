package filestore

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/MrZeack/lok/internal/secret"
	"github.com/MrZeack/lok/internal/store"
)

// Format identifies a supported configuration file format.
type Format string

const (
	FormatEnv  Format = "env"
	FormatJSON Format = "json"
	FormatYAML Format = "yaml"
	FormatINI  Format = "ini"
)

// Options configures a file-backed secret store.
type Options struct {
	Path     string
	Format   Format
	Optional bool
	Include  []string
	Exclude  []string
}

type kvPair struct {
	key   string
	value string
}

type fileDriver interface {
	load(data []byte) ([]kvPair, error)
	set(data []byte, key, value string) ([]byte, error)
	del(data []byte, key string) ([]byte, error)
}

// Store implements store.Store for .env, .json, .yaml/.yml, and .ini files.
type Store struct {
	path     string
	format   Format
	optional bool
	include  []string
	exclude  []string
	driver   fileDriver
}

// DetectFormat infers the config format from a file path.
func DetectFormat(filePath string) (Format, error) {
	base := strings.ToLower(filepath.Base(filePath))
	if base == ".env" || strings.HasPrefix(base, ".env.") || strings.HasSuffix(base, ".env") {
		return FormatEnv, nil
	}
	switch strings.ToLower(filepath.Ext(base)) {
	case ".json":
		return FormatJSON, nil
	case ".yaml", ".yml":
		return FormatYAML, nil
	case ".ini", ".cfg":
		return FormatINI, nil
	default:
		return "", fmt.Errorf("cannot detect format for %q (supported: .env, .json, .yaml, .yml, .ini, .cfg; use --format to override)", filePath)
	}
}

// ParseFormat validates a user-provided format string.
func ParseFormat(s string) (Format, error) {
	switch Format(strings.ToLower(strings.TrimSpace(s))) {
	case "":
		return "", nil
	case FormatEnv:
		return FormatEnv, nil
	case FormatJSON:
		return FormatJSON, nil
	case FormatYAML, "yml":
		return FormatYAML, nil
	case FormatINI, "cfg":
		return FormatINI, nil
	default:
		return "", fmt.Errorf("unsupported file format %q (supported: env, json, yaml, ini)", s)
	}
}

// New constructs a file-backed store.
func New(opts Options) (*Store, error) {
	if strings.TrimSpace(opts.Path) == "" {
		return nil, errors.New("file path cannot be empty")
	}
	format := opts.Format
	if format == "" {
		var err error
		format, err = DetectFormat(opts.Path)
		if err != nil {
			return nil, err
		}
	} else {
		var err error
		format, err = ParseFormat(string(format))
		if err != nil {
			return nil, err
		}
	}

	var drv fileDriver
	switch format {
	case FormatEnv:
		drv = envDriver{}
	case FormatJSON:
		drv = jsonDriver{}
	case FormatYAML:
		drv = yamlDriver{}
	case FormatINI:
		drv = iniDriver{}
	default:
		return nil, fmt.Errorf("unsupported format %q", format)
	}

	return &Store{
		path:     opts.Path,
		format:   format,
		optional: opts.Optional,
		include:  opts.Include,
		exclude:  opts.Exclude,
		driver:   drv,
	}, nil
}

func (s *Store) Name() string    { return "file:" + s.path }
func (s *Store) Backend() string { return string(s.format) }

func (s *Store) Get(key string) (secret.Secret, error) {
	if err := secret.ValidateKey(key); err != nil {
		return secret.Secret{}, err
	}
	data, err := readSecretFile(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return secret.Secret{}, store.ErrNotFound
		}
		return secret.Secret{}, fmt.Errorf("read %q: %w", s.path, err)
	}
	pairs, err := s.driver.load(data)
	if err != nil {
		return secret.Secret{}, fmt.Errorf("parse %q: %w", s.path, err)
	}
	for _, kv := range pairs {
		if kv.key == key && s.allowed(kv.key) {
			envName, err := secret.ToEnvName(kv.key)
			if err != nil {
				return secret.Secret{}, err
			}
			return secret.Secret{
				Entry: secret.Entry{
					Key:     kv.key,
					EnvName: envName,
					Length:  utf8.RuneCountInString(kv.value),
					Source:  s.Name(),
					Backend: s.Backend(),
				},
				Value: kv.value,
			}, nil
		}
	}
	return secret.Secret{}, store.ErrNotFound
}

func (s *Store) Set(key, value string) error {
	if err := secret.ValidateKey(key); err != nil {
		return err
	}
	var existing []byte
	data, err := readSecretFile(s.path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("read %q: %w", s.path, err)
		}
	} else {
		existing = data
	}

	updated, err := s.driver.set(existing, key, value)
	if err != nil {
		return fmt.Errorf("update %q: %w", s.path, err)
	}
	return writeFileAtomic(s.path, updated)
}

func (s *Store) Delete(key string) error {
	if err := secret.ValidateKey(key); err != nil {
		return err
	}
	data, err := readSecretFile(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return store.ErrNotFound
		}
		return fmt.Errorf("read %q: %w", s.path, err)
	}
	updated, err := s.driver.del(data, key)
	if err != nil {
		return err
	}
	return writeFileAtomic(s.path, updated)
}

func (s *Store) List() ([]secret.Entry, error) {
	items, err := s.LoadAll()
	if err != nil {
		return nil, err
	}
	entries := make([]secret.Entry, len(items))
	for i, item := range items {
		entries[i] = item.Entry
	}
	return entries, nil
}

func (s *Store) LoadAll() ([]secret.Secret, error) {
	data, err := readSecretFile(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && s.optional {
			return nil, nil
		}
		return nil, fmt.Errorf("read %q: %w", s.path, err)
	}
	pairs, err := s.driver.load(data)
	if err != nil {
		return nil, fmt.Errorf("parse %q: %w", s.path, err)
	}

	out := make([]secret.Secret, 0, len(pairs))
	for _, kv := range pairs {
		if !s.allowed(kv.key) {
			continue
		}
		envName, err := secret.ToEnvName(kv.key)
		if err != nil {
			continue
		}
		out = append(out, secret.Secret{
			Entry: secret.Entry{
				Key:     kv.key,
				EnvName: envName,
				Length:  utf8.RuneCountInString(kv.value),
				Source:  s.Name(),
				Backend: s.Backend(),
			},
			Value: kv.value,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Key < out[j].Key
	})
	return out, nil
}

func (s *Store) allowed(key string) bool {
	if len(s.include) > 0 {
		matched := false
		for _, pat := range s.include {
			if matchKeyPattern(pat, key) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	for _, pat := range s.exclude {
		if matchKeyPattern(pat, key) {
			return false
		}
	}
	return true
}

func matchKeyPattern(pattern, key string) bool {
	if pattern == key {
		return true
	}
	if strings.HasSuffix(pattern, ".*") {
		prefix := strings.TrimSuffix(pattern, "*")
		if strings.HasPrefix(key, prefix) {
			return true
		}
	}
	ok, err := path.Match(pattern, key)
	return err == nil && ok
}

func writeFileAtomic(targetPath string, content []byte) error {
	const perm = os.FileMode(0o600)

	if info, err := os.Lstat(targetPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to write secrets through symlink %q", targetPath)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("refusing to write secrets to non-regular file %q", targetPath)
		}
	}

	dir := filepath.Dir(targetPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create directory %q: %w", dir, err)
	}

	tmp, err := os.CreateTemp(dir, ".lok-tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if _, err := tmp.Write(content); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		return fmt.Errorf("replace %q: %w", targetPath, err)
	}
	cleanup = false
	return nil
}

// MaxFileBytes bounds how much of a secrets file is read, so a huge or endless source
// (declared by a repository's lok.yaml) cannot exhaust memory.
const MaxFileBytes = 1 << 20

// readSecretFile reads a regular file of at most MaxFileBytes. Special files are refused
// before opening, because opening a FIFO for reading blocks until a writer appears.
func readSecretFile(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%q is not a regular file", path)
	}
	f, err := os.Open(path) //nolint:gosec // the user chose this secret file; regular-file and size checks follow
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }() // read-only: a close error cannot lose data
	if info, err = f.Stat(); err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%q is not a regular file", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxFileBytes {
		return nil, fmt.Errorf("%q exceeds %d bytes", path, MaxFileBytes)
	}
	return data, nil
}
