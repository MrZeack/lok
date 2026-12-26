package secret_test

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/MrZeack/lok/internal/secret"
)

func TestValidateKey(t *testing.T) {
	valid := []string{
		"API_KEY",
		"db.password",
		"auth.oauth.client-secret",
		"section_1.token",
		"a",
	}
	for _, k := range valid {
		if err := secret.ValidateKey(k); err != nil {
			t.Errorf("ValidateKey(%q) unexpected error: %v", k, err)
		}
	}

	invalid := []string{
		"",
		"   ",
		"has space",
		"has\nnewline",
		".leadingdot",
		"trailingdot.",
		"double..dot",
		"__lok_index__",
		"bad=char",
		strings.Repeat("a", 257),
	}
	for _, k := range invalid {
		if err := secret.ValidateKey(k); err == nil {
			t.Errorf("ValidateKey(%q) expected error, got nil", k)
		}
	}
}

func TestValidateNamespace(t *testing.T) {
	valid := []string{"default", "my-app", "prod_v2", "org.project"}
	for _, ns := range valid {
		if err := secret.ValidateNamespace(ns); err != nil {
			t.Errorf("ValidateNamespace(%q) unexpected error: %v", ns, err)
		}
	}

	invalid := []string{"", " ", "-bad", ".bad", "a:b", "a/b", "a..b", strings.Repeat("x", 65)}
	for _, ns := range invalid {
		if err := secret.ValidateNamespace(ns); err == nil {
			t.Errorf("ValidateNamespace(%q) expected error, got nil", ns)
		}
	}
}

func TestToEnvName(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"API_KEY", "API_KEY"},
		{"api_key", "API_KEY"},
		{"db.password", "DB_PASSWORD"},
		{"auth.oauth.client-secret", "AUTH_OAUTH_CLIENT_SECRET"},
		{"database.primary.url", "DATABASE_PRIMARY_URL"},
		{"my-service/token", "MY_SERVICE_TOKEN"},
	}
	for _, tc := range cases {
		got, err := secret.ToEnvName(tc.in)
		if err != nil {
			t.Fatalf("ToEnvName(%q) unexpected error: %v", tc.in, err)
		}
		if got != tc.want {
			t.Errorf("ToEnvName(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	for _, bad := range []string{"", "...", "123_BAD", "---"} {
		if got, err := secret.ToEnvName(bad); err == nil {
			t.Errorf("ToEnvName(%q) = %q, expected error", bad, got)
		}
	}
}

func TestMaskNeverRevealsFullSecret(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"empty", "", "(empty)"},
		{"len 1", "a", "****"},
		{"len 4", "abcd", "****"},
		{"len 6", "abcdef", "****"},
		{"len 7", "abcdefg", "****"},
		{"len 11", "0123456789a", "****"},
		{"len 12", "0123456789ab", "****ab"},
		{"len 17", "sk_live_123456789", "****89"},
		{"len 23", "sk_live_123456789abcdef", "****ef"},
		{"len 24", "sk_live_123456789abcdefg", "sk****fg"},
		{"long api key", "sk_live_super_secret_token_a9f2", "sk****f2"},
		{"utf8 runes", "áéíóú1234567890ñü", "****ñü"},
		{"control chars sanitized", "\x1b[31msecretvalue12345678\n", "?[****8?"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := secret.Mask(tc.in)
			if got != tc.want {
				t.Fatalf("Mask(%q) = %q, want %q", tc.in, got, tc.want)
			}
			if tc.in != "" && got == tc.in {
				t.Fatalf("Mask(%q) leaked full secret", tc.in)
			}
		})
	}
}

func TestSecretStringerNeverLeaksRawValue(t *testing.T) {
	raw := "super_sensitive_token_987654321"
	s := secret.Secret{
		Entry: secret.Entry{
			Key:     "API_TOKEN",
			EnvName: "API_TOKEN",
			Source:  "keyring:default",
			Backend: "keyring",
		},
		Value: raw,
	}

	for _, formatted := range []string{fmt.Sprint(s), fmt.Sprintf("%+v", s), fmt.Sprintf("%#v", s)} {
		if strings.Contains(formatted, raw) {
			t.Fatalf("formatted secret leaked raw value: %s", formatted)
		}
	}
}

func TestGenerateFormatsAndEntropy(t *testing.T) {
	formats := []struct {
		format  secret.Format
		length  int
		pattern *regexp.Regexp
		wantLen int
	}{
		{secret.FormatURLSafe, 32, regexp.MustCompile(`^[A-Za-z0-9_-]{32}$`), 32},
		{secret.FormatHex, 40, regexp.MustCompile(`^[0-9a-f]{40}$`), 40},
		{secret.FormatAlnum, 24, regexp.MustCompile(`^[A-Za-z0-9]{24}$`), 24},
		{secret.FormatASCII, 24, regexp.MustCompile(`^[\x21-\x7e]{24}$`), 24},
		{secret.FormatBase64, 32, regexp.MustCompile(`^[A-Za-z0-9+/=]{44}$`), 44},
		{secret.FormatUUID, 0, regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`), 36},
	}

	for _, tc := range formats {
		t.Run(string(tc.format), func(t *testing.T) {
			v1, err := secret.Generate(secret.GenerateOptions{Format: tc.format, Length: tc.length})
			if err != nil {
				t.Fatalf("Generate(%s) error: %v", tc.format, err)
			}
			v2, err := secret.Generate(secret.GenerateOptions{Format: tc.format, Length: tc.length})
			if err != nil {
				t.Fatalf("Generate(%s) second error: %v", tc.format, err)
			}
			if len(v1) != tc.wantLen {
				t.Fatalf("len(v1) = %d, want %d (%q)", len(v1), tc.wantLen, v1)
			}
			if !tc.pattern.MatchString(v1) {
				t.Fatalf("v1 = %q does not match pattern %s", v1, tc.pattern)
			}
			if v1 == v2 {
				t.Fatalf("two generated %s secrets collided", tc.format)
			}
		})
	}
}

func TestGenerateDeterministicWithCustomReader(t *testing.T) {
	seed := bytes.Repeat([]byte{0x42, 0x19, 0x7f, 0x03}, 32)
	v1, err := secret.Generate(secret.GenerateOptions{
		Format: secret.FormatHex,
		Length: 16,
		Rand:   bytes.NewReader(seed),
	})
	if err != nil {
		t.Fatalf("Generate error: %v", err)
	}
	v2, err := secret.Generate(secret.GenerateOptions{
		Format: secret.FormatHex,
		Length: 16,
		Rand:   bytes.NewReader(seed),
	})
	if err != nil {
		t.Fatalf("Generate error: %v", err)
	}
	if v1 != v2 {
		t.Fatalf("expected deterministic generation with custom reader: %q != %q", v1, v2)
	}
}

func TestGenerateValidationErrors(t *testing.T) {
	cases := []secret.GenerateOptions{
		{Format: "unknown", Length: 32},
		{Format: secret.FormatHex, Length: 4},
		{Format: secret.FormatURLSafe, Length: 5000},
	}
	for _, opts := range cases {
		if _, err := secret.Generate(opts); err == nil {
			t.Errorf("Generate(%+v) expected error, got nil", opts)
		}
	}

	// Default options produce a 32-char URL-safe secret.
	defVal, err := secret.Generate(secret.GenerateOptions{})
	if err != nil || len(defVal) != secret.DefaultGenerateLength {
		t.Fatalf("Generate(default) = (%d chars, %v)", len(defVal), err)
	}

	// Reader errors propagate for alphabet, base64, and uuid formats.
	readErr := errors.New("rng broken")
	for _, fmtType := range []secret.Format{secret.FormatHex, secret.FormatBase64, secret.FormatUUID} {
		if _, err := secret.Generate(secret.GenerateOptions{
			Format: fmtType,
			Length: 16,
			Rand:   iotest.ErrReader(readErr),
		}); !errors.Is(err, readErr) {
			t.Errorf("Generate(%s) with failing reader = %v, want %v", fmtType, err, readErr)
		}
	}
}

func TestIsDangerousEnvName(t *testing.T) {
	dangerous := []string{
		"PATH", "HOME", "BASH_ENV", "ENV", "IFS", "PROMPT_COMMAND", "NODE_OPTIONS",
		"PYTHONSTARTUP", "PYTHONPATH", "PERL5OPT", "RUBYOPT", "JAVA_TOOL_OPTIONS",
		"XDG_CONFIG_HOME", "LD_PRELOAD", "LD_LIBRARY_PATH", "DYLD_INSERT_LIBRARIES",
		"GIT_SSH_COMMAND", "GIT_DIR", "GIT_CONFIG_COUNT", "NPM_CONFIG_SCRIPT_SHELL",
	}
	for _, name := range dangerous {
		if !secret.IsDangerousEnvName(name) {
			t.Errorf("IsDangerousEnvName(%q) = false, want true", name)
		}
	}
	safe := []string{"API_KEY", "DB_PASSWORD", "GITHUB_TOKEN", "NPM_TOKEN", "PATHFINDER_KEY", "HOMEBREW_GITHUB_API_TOKEN", "OLD_PRELOAD"}
	for _, name := range safe {
		if secret.IsDangerousEnvName(name) {
			t.Errorf("IsDangerousEnvName(%q) = true, want false", name)
		}
	}
}

func TestMaskRevealsAtMostOneSixthOfSecret(t *testing.T) {
	for n := 1; n <= 200; n++ {
		value := strings.Repeat("x", n)
		masked := secret.Mask(value)
		revealed := len([]rune(masked)) - len("****")
		if revealed*6 > n {
			t.Fatalf("Mask of %d chars reveals %d chars (> 1/6)", n, revealed)
		}
		if n >= 12 {
			_, suffix, ok := strings.Cut(masked, "****")
			if !ok || len([]rune(suffix)) < 2 {
				t.Fatalf("Mask of %d chars = %q, want at least 2 trailing chars", n, masked)
			}
		}
	}
}

func TestIsDangerousEnvNameCoversToolchainPagerProxyAndTLSHooks(t *testing.T) {
	dangerous := []string{
		// loaders and libc
		"GCONV_PATH", "LOCPATH", "NLSPATH", "HOSTALIASES", "RES_OPTIONS",
		// shells, pagers, editors, browsers, askpass
		"CDPATH", "INPUTRC", "LESSOPEN", "LESSCLOSE", "PAGER", "MANPAGER", "EDITOR", "VISUAL",
		"BROWSER", "SSH_ASKPASS", "SUDO_ASKPASS",
		// build toolchains
		"GOFLAGS", "GOTOOLCHAIN", "GOPROXY", "GOSUMDB", "GONOSUMDB", "GOINSECURE", "GOENV", "GOROOT", "GOEXPERIMENT",
		"CGO_CFLAGS", "CGO_LDFLAGS", "CC", "CXX", "CPP", "LD", "AR", "CFLAGS", "CXXFLAGS", "CPPFLAGS", "LDFLAGS",
		"MAKEFLAGS", "MAKEFILES", "GNUMAKEFLAGS", "MFLAGS",
		"RUSTC", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER", "RUSTFLAGS", "RUSTDOCFLAGS",
		"CARGO_BUILD_RUSTC_WRAPPER", "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER", "CARGO_HOME",
		// interpreters
		"PYTHONWARNINGS", "PYTHONBREAKPOINT", "PYTHONINSPECT", "PYTHONUSERBASE", "PERL5DB",
		"NODE_EXTRA_CA_CERTS", "NODE_TLS_REJECT_UNAUTHORIZED", "NODE_REPL_EXTERNAL_MODULE",
		"GEM_HOME", "GEM_PATH", "BUNDLE_GEMFILE", "CLASSPATH",
		"DOTNET_STARTUP_HOOKS", "CORECLR_PROFILER_PATH", "COR_PROFILER_PATH", "COR_ENABLE_PROFILING",
		// network and TLS trust
		"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "FTP_PROXY",
		"SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "AWS_CA_BUNDLE",
		"PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL",
		// container and cluster targets
		"DOCKER_HOST", "DOCKER_CONFIG", "KUBECONFIG",
	}
	for _, name := range dangerous {
		if !secret.IsDangerousEnvName(name) {
			t.Errorf("IsDangerousEnvName(%q) = false, want true", name)
		}
	}
	safe := []string{
		"GOOGLE_API_KEY", "GOPHER_TOKEN", "CARGO_REGISTRY_TOKEN", "CARGO_REGISTRIES_CRATES_IO_TOKEN",
		"CCACHE_KEY", "LDAP_PASSWORD", "EDITOR_API_KEY", "AWS_SECRET_ACCESS_KEY", "DOCKER_PASSWORD",
		"PROXY_TOKEN", "PYTHON_ANYWHERE_TOKEN",
	}
	for _, name := range safe {
		if secret.IsDangerousEnvName(name) {
			t.Errorf("IsDangerousEnvName(%q) = true, want false", name)
		}
	}
}
