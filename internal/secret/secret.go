package secret

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math/big"
	"regexp"
	"strings"
	"unicode"
)

const (
	// ReservedIndexKey is used internally by keyring stores to track key names.
	ReservedIndexKey = "__lok_index__"

	// DefaultNamespace is the default OS keyring namespace.
	DefaultNamespace = "default"

	// DefaultGenerateLength is the default character/byte length for generated secrets.
	DefaultGenerateLength = 32

	minGenerateLength = 8
	maxGenerateLength = 4096
	maxKeyLength      = 256
)

var (
	keyPattern       = regexp.MustCompile(`^[A-Za-z0-9._/-]+$`)
	namespacePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	envNamePattern   = regexp.MustCompile(`^[A-Z_][A-Z0-9_]*$`)
)

// Entry describes a secret without holding its value, making listings safe by design.
type Entry struct {
	Key     string `json:"key"`
	EnvName string `json:"env_name"`
	Length  int    `json:"length"`
	Source  string `json:"source"`
	Backend string `json:"backend"`
}

// Secret holds a resolved secret value alongside its metadata.
// Its String and GoString implementations always return a masked preview.
type Secret struct {
	Entry
	Value string
}

// String returns a masked representation and never exposes Value.
func (s Secret) String() string {
	return fmt.Sprintf("%s=%s", s.Key, Mask(s.Value))
}

// GoString returns a masked representation and never exposes Value.
func (s Secret) GoString() string {
	return fmt.Sprintf("secret.Secret{Key:%q, EnvName:%q, Source:%q, Backend:%q, Value:%q}",
		s.Key, s.EnvName, s.Source, s.Backend, Mask(s.Value))
}

// ValidateKey checks that key is safe for storage in keyrings and config files.
func ValidateKey(key string) error {
	if key == "" {
		return errors.New("secret key cannot be empty")
	}
	if len(key) > maxKeyLength {
		return fmt.Errorf("secret key exceeds maximum length of %d characters", maxKeyLength)
	}
	if key == ReservedIndexKey {
		return fmt.Errorf("secret key %q is reserved", ReservedIndexKey)
	}
	if strings.HasPrefix(key, ".") || strings.HasSuffix(key, ".") || strings.Contains(key, "..") {
		return fmt.Errorf("secret key %q contains invalid dot path segments", key)
	}
	if !keyPattern.MatchString(key) {
		return fmt.Errorf("secret key %q contains invalid characters (allowed: letters, digits, '.', '_', '-', '/')", key)
	}
	return nil
}

// ValidateNamespace checks that ns is a safe keyring namespace name.
func ValidateNamespace(ns string) error {
	if ns == "" {
		return errors.New("namespace cannot be empty")
	}
	if strings.Contains(ns, "..") || !namespacePattern.MatchString(ns) {
		return fmt.Errorf("invalid namespace %q (allowed: alphanumeric start, up to 64 chars of letters, digits, '.', '_', '-')", ns)
	}
	return nil
}

// ToEnvName converts a flat or dot-path secret key into an uppercase POSIX env var name.
func ToEnvName(key string) (string, error) {
	if strings.TrimSpace(key) == "" {
		return "", errors.New("cannot derive environment variable name from empty key")
	}
	var b strings.Builder
	b.Grow(len(key))
	prevUnderscore := false
	for _, r := range key {
		switch {
		case r == '.' || r == '-' || r == '/' || unicode.IsSpace(r):
			if !prevUnderscore {
				b.WriteByte('_')
				prevUnderscore = true
			}
		case r == '_':
			if !prevUnderscore {
				b.WriteByte('_')
				prevUnderscore = true
			}
		default:
			b.WriteRune(unicode.ToUpper(r))
			prevUnderscore = false
		}
	}
	normalized := strings.Trim(b.String(), "_")
	if normalized == "" || !envNamePattern.MatchString(normalized) {
		return "", fmt.Errorf("key %q cannot be converted to a valid environment variable name", key)
	}
	return normalized, nil
}

// Mask returns a short masked preview that never exposes more than one sixth of the secret.
// Whenever characters are revealed (len >= 12), at least 2 trailing characters are shown.
func Mask(value string) string {
	runes := []rune(value)
	n := len(runes)
	if n == 0 {
		return "(empty)"
	}

	// Reveal at most one sixth of the secret, prioritizing 2 trailing characters for identification.
	var prefixLen, suffixLen int
	switch {
	case n < 12:
		return "****"
	case n < 24:
		prefixLen = 0
		suffixLen = 2
	default:
		prefixLen = 2
		suffixLen = 2
	}

	prefix := sanitizePreviewRunes(runes[:prefixLen])
	suffix := sanitizePreviewRunes(runes[n-suffixLen:])
	return prefix + "****" + suffix
}

func sanitizePreviewRunes(rs []rune) string {
	out := make([]rune, len(rs))
	for i, r := range rs {
		if r < 0x20 || r == 0x7f {
			out[i] = '?'
		} else {
			out[i] = r
		}
	}
	return string(out)
}

// Format defines the character set / encoding of a generated secret.
type Format string

const (
	FormatURLSafe Format = "urlsafe"
	FormatHex     Format = "hex"
	FormatAlnum   Format = "alnum"
	FormatASCII   Format = "ascii"
	FormatBase64  Format = "base64"
	FormatUUID    Format = "uuid"
)

const (
	alphabetURLSafe = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	alphabetHex     = "0123456789abcdef"
	alphabetAlnum   = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	alphabetASCII   = "!\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~"
)

// GenerateOptions configures secret generation.
type GenerateOptions struct {
	Format Format
	Length int
	Rand   io.Reader
}

// Generate creates a cryptographically secure random secret.
func Generate(opts GenerateOptions) (string, error) {
	format := opts.Format
	if format == "" {
		format = FormatURLSafe
	}
	rng := opts.Rand
	if rng == nil {
		rng = rand.Reader
	}

	if format == FormatUUID {
		return generateUUID(rng)
	}

	length := opts.Length
	if length == 0 {
		length = DefaultGenerateLength
	}
	if length < minGenerateLength || length > maxGenerateLength {
		return "", fmt.Errorf("length must be between %d and %d (got %d)", minGenerateLength, maxGenerateLength, length)
	}

	switch format {
	case FormatURLSafe:
		return generateFromAlphabet(rng, alphabetURLSafe, length)
	case FormatHex:
		return generateFromAlphabet(rng, alphabetHex, length)
	case FormatAlnum:
		return generateFromAlphabet(rng, alphabetAlnum, length)
	case FormatASCII:
		return generateFromAlphabet(rng, alphabetASCII, length)
	case FormatBase64:
		buf := make([]byte, length)
		if _, err := io.ReadFull(rng, buf); err != nil {
			return "", fmt.Errorf("generate random bytes: %w", err)
		}
		return base64.StdEncoding.EncodeToString(buf), nil
	default:
		return "", fmt.Errorf("unsupported format %q (supported: urlsafe, hex, base64, alnum, ascii, uuid)", format)
	}
}

func generateFromAlphabet(rng io.Reader, alphabet string, length int) (string, error) {
	max := big.NewInt(int64(len(alphabet)))
	out := make([]byte, length)
	for i := range length {
		idx, err := rand.Int(rng, max)
		if err != nil {
			return "", fmt.Errorf("generate random character: %w", err)
		}
		out[i] = alphabet[idx.Int64()]
	}
	return string(out), nil
}

func generateUUID(rng io.Reader) (string, error) {
	var b [16]byte
	if _, err := io.ReadFull(rng, b[:]); err != nil {
		return "", fmt.Errorf("generate uuid bytes: %w", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // variant 10
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

// dangerousEnvNames control which code a child runs (loaders, shells, pagers, editors,
// build toolchains, interpreters) or whom it trusts (proxies, CA bundles, remote daemons).
var dangerousEnvNames = setOf(
	// Process lookup, shells and libc.
	"PATH", "HOME", "SHELL", "IFS", "ENV", "BASH_ENV", "SHELLOPTS", "BASHOPTS", "PS4",
	"PROMPT_COMMAND", "ZDOTDIR", "CDPATH", "INPUTRC", "TMPDIR",
	"XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CONFIG_DIRS",
	"GCONV_PATH", "LOCPATH", "NLSPATH", "HOSTALIASES", "RES_OPTIONS",
	// Programs that tools launch on the user's behalf.
	"LESSOPEN", "LESSCLOSE", "PAGER", "MANPAGER", "EDITOR", "VISUAL", "BROWSER",
	"SSH_ASKPASS", "SUDO_ASKPASS",
	// Build toolchains.
	"GOFLAGS", "GOTOOLCHAIN", "GOPROXY", "GOSUMDB", "GONOSUMDB", "GONOSUMCHECK", "GOPRIVATE",
	"GONOPROXY", "GOINSECURE", "GOENV", "GOROOT", "GOPATH", "GOBIN", "GOEXPERIMENT",
	"CC", "CXX", "CPP", "LD", "AR", "CFLAGS", "CXXFLAGS", "CPPFLAGS", "LDFLAGS",
	"MAKEFLAGS", "MAKEFILES", "GNUMAKEFLAGS", "MFLAGS",
	"RUSTC", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER", "RUSTFLAGS", "RUSTDOCFLAGS",
	// Interpreters and runtimes.
	"NODE_OPTIONS", "NODE_PATH", "NODE_EXTRA_CA_CERTS", "NODE_TLS_REJECT_UNAUTHORIZED",
	"NODE_REPL_EXTERNAL_MODULE",
	"PYTHONSTARTUP", "PYTHONPATH", "PYTHONHOME", "PYTHONWARNINGS", "PYTHONBREAKPOINT",
	"PYTHONINSPECT", "PYTHONUSERBASE", "PYTHONEXECUTABLE",
	"PERL5OPT", "PERL5LIB", "PERLLIB", "PERL5DB", "RUBYOPT", "RUBYLIB",
	"GEM_HOME", "GEM_PATH", "BUNDLE_GEMFILE",
	"JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS", "CLASSPATH",
	"DOTNET_STARTUP_HOOKS", "COR_PROFILER", "COR_PROFILER_PATH", "COR_ENABLE_PROFILING",
	// Network and TLS trust, remote daemons.
	"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "FTP_PROXY",
	"SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "AWS_CA_BUNDLE",
	"DOCKER_HOST", "DOCKER_CONFIG", "KUBECONFIG",
)

var dangerousEnvPrefixes = []string{"LD_", "DYLD_", "GIT_", "NPM_CONFIG_", "CGO_", "CARGO_", "CORECLR_", "PIP_"}

func setOf(names ...string) map[string]struct{} {
	m := make(map[string]struct{}, len(names))
	for _, n := range names {
		m[n] = struct{}{}
	}
	return m
}

// IsDangerousEnvName reports whether injecting name could alter which code a child process
// runs or whom it trusts. Cargo registry tokens stay allowed: they are credentials, not hooks.
func IsDangerousEnvName(name string) bool {
	if _, ok := dangerousEnvNames[name]; ok {
		return true
	}
	if strings.HasPrefix(name, "CARGO_") && strings.HasSuffix(name, "_TOKEN") {
		return false
	}
	for _, prefix := range dangerousEnvPrefixes {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}
