package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/MrZeack/lok"
	"github.com/MrZeack/lok/internal/cli"
	"github.com/MrZeack/lok/internal/reveal"
	"github.com/MrZeack/lok/internal/secret"
	"github.com/MrZeack/lok/internal/store/keyring"
)

type harness struct {
	app     *cli.App
	mem     *keyring.MemoryProvider
	dir     string
	stdout  bytes.Buffer
	stderr  bytes.Buffer
	env     map[string]string
	isTTY   bool
	passIn  string
	randBuf []byte
	// presence simulates the OS dialog; nil leaves App.ConfirmPresence unset.
	presence func(key, source string) error
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	h := &harness{
		mem: keyring.NewMemoryProvider(),
		dir: t.TempDir(),
		env: map[string]string{},
	}
	h.presence = func(string, string) error { return nil }
	h.app = &cli.App{
		Stdout:          &h.stdout,
		Stderr:          &h.stderr,
		KeyringProvider: h.mem,
		Getwd:           func() (string, error) { return h.dir, nil },
		IsTTY:           func() bool { return h.isTTY },
		ReadPassword:    func() ([]byte, error) { return []byte(h.passIn), nil },
		LookupEnv: func(k string) (string, bool) {
			v, ok := h.env[k]
			return v, ok
		},
	}
	return h
}

func (h *harness) run(stdin string, args ...string) int {
	h.stdout.Reset()
	h.stderr.Reset()
	h.app.Stdin = strings.NewReader(stdin)
	if len(h.randBuf) > 0 {
		h.app.Rand = bytes.NewReader(h.randBuf)
	}
	h.app.ConfirmPresence = h.presence
	return h.app.Run(context.Background(), args)
}

func TestVersionAndHelp(t *testing.T) {
	h := newHarness(t)
	if code := h.run("", "--version"); code != 0 {
		t.Fatalf("--version exit = %d, stderr = %s", code, h.stderr.String())
	}
	if !strings.Contains(h.stdout.String(), lok.Version()) {
		t.Fatalf("--version output %q does not include %q", h.stdout.String(), lok.Version())
	}
	if code := h.run("", "help"); code != 0 || !strings.Contains(h.stdout.String(), "Usage:") {
		t.Fatalf("help failed: code=%d out=%q", code, h.stdout.String())
	}
}

func TestSetGetNeverRevealsListAndRmInKeyring(t *testing.T) {
	h := newHarness(t)
	raw := "sk_live_super_secret_token_98765"

	// Reject passing secret as positional CLI arg.
	if code := h.run("", "set", "API_KEY", raw); code == 0 {
		t.Fatalf("expected error when passing secret value as CLI argument")
	}

	// Set via stdin pipe.
	if code := h.run(raw+"\n", "set", "API_KEY"); code != 0 {
		t.Fatalf("set exit = %d, stderr = %s", code, h.stderr.String())
	}
	if strings.Contains(h.stdout.String()+h.stderr.String(), raw) {
		t.Fatalf("set leaked raw secret in output")
	}

	// Default get MUST only return masked preview, never raw secret.
	if code := h.run("", "get", "API_KEY"); code != 0 {
		t.Fatalf("get exit = %d, stderr = %s", code, h.stderr.String())
	}
	gotMasked := strings.TrimSpace(h.stdout.String())
	if gotMasked != secret.Mask(raw) {
		t.Fatalf("get = %q, want masked %q", gotMasked, secret.Mask(raw))
	}
	if strings.Contains(gotMasked, raw) {
		t.Fatalf("get leaked raw secret")
	}

	// Reveal without TTY MUST fail even if answers are piped.
	h.isTTY = false
	h.randBuf = []byte{0x12, 0x34}
	if code := h.run("y\nAPI_KEY 1234\n", "get", "--reveal", "API_KEY"); code == 0 {
		t.Fatalf("expected --reveal to fail without interactive TTY")
	}
	if strings.Contains(h.stdout.String(), raw) {
		t.Fatalf("non-TTY reveal leaked secret")
	}

	// Reveal with LOK_NO_REVEAL=1 MUST fail even on TTY.
	h.isTTY = true
	h.env["LOK_NO_REVEAL"] = "1"
	if code := h.run("y\nAPI_KEY 1234\n", "get", "--reveal", "API_KEY"); code == 0 {
		t.Fatalf("expected --reveal to fail under LOK_NO_REVEAL=1")
	}
	delete(h.env, "LOK_NO_REVEAL")

	// Reveal with interactive TTY + double confirmation succeeds.
	h.isTTY = true
	h.randBuf = []byte{0xde, 0xad}
	if code := h.run("y\nAPI_KEY DEAD\n", "get", "--reveal", "API_KEY"); code != 0 {
		t.Fatalf("double-confirmed reveal failed: code=%d stderr=%s", code, h.stderr.String())
	}
	if strings.TrimSpace(h.stdout.String()) != raw {
		t.Fatalf("revealed value = %q, want %q", h.stdout.String(), raw)
	}

	// List table shows compact KEY, LENGTH, SOURCE without redundant ENV/BACKEND columns.
	if code := h.run("", "list"); code != 0 {
		t.Fatalf("list failed: %s", h.stderr.String())
	}
	tableOut := h.stdout.String()
	if strings.Contains(tableOut, raw) {
		t.Fatalf("list table leaked secret value")
	}
	if !strings.Contains(tableOut, "KEY") || !strings.Contains(tableOut, "LENGTH") || !strings.Contains(tableOut, "SOURCE") {
		t.Fatalf("list table missing expected headers:\n%s", tableOut)
	}
	if strings.Contains(tableOut, "ENV") || strings.Contains(tableOut, "BACKEND") {
		t.Fatalf("list table should not include redundant ENV/BACKEND columns:\n%s", tableOut)
	}
	if !strings.Contains(tableOut, "32 chars") || strings.Contains(tableOut, "API_KEY -> API_KEY") {
		t.Fatalf("list table unexpected format:\n%s", tableOut)
	}

	// List JSON returns key metadata with length and without values.
	if code := h.run("", "list", "--json"); code != 0 {
		t.Fatalf("list --json failed: %s", h.stderr.String())
	}
	if strings.Contains(h.stdout.String(), raw) {
		t.Fatalf("list --json leaked secret value")
	}
	var entries []secret.Entry
	if err := json.Unmarshal(h.stdout.Bytes(), &entries); err != nil {
		t.Fatalf("invalid list JSON: %v", err)
	}
	if len(entries) != 1 || entries[0].Key != "API_KEY" || entries[0].Length != len(raw) {
		t.Fatalf("unexpected entries: %+v", entries)
	}

	// Remove key.
	if code := h.run("", "rm", "API_KEY"); code != 0 {
		t.Fatalf("rm failed: %s", h.stderr.String())
	}
	if code := h.run("", "get", "API_KEY"); code == 0 {
		t.Fatalf("expected get to fail after rm")
	}
}

func TestGenNeverPrintsRawSecretAndProtectsOverwrite(t *testing.T) {
	h := newHarness(t)
	if code := h.run("", "gen", "--type", "hex", "--length", "32", "JWT_SECRET"); code != 0 {
		t.Fatalf("gen failed: code=%d stderr=%s", code, h.stderr.String())
	}

	stored, err := h.mem.Get("lok:default", "JWT_SECRET")
	if err != nil {
		t.Fatalf("generated secret not stored in keyring: %v", err)
	}
	if len(stored) != 32 {
		t.Fatalf("len(stored) = %d, want 32", len(stored))
	}
	if strings.Contains(h.stdout.String()+h.stderr.String(), stored) {
		t.Fatalf("gen printed raw generated secret: %s", h.stdout.String())
	}
	if !strings.Contains(h.stdout.String(), secret.Mask(stored)) {
		t.Fatalf("gen output should contain masked preview: %q", h.stdout.String())
	}

	// Overwrite rejected without --force.
	if code := h.run("", "gen", "JWT_SECRET"); code == 0 {
		t.Fatalf("expected error overwriting existing key without --force")
	}
	// Overwrite allowed with --force.
	if code := h.run("", "gen", "--force", "--type", "uuid", "JWT_SECRET"); code != 0 {
		t.Fatalf("gen --force failed: %s", h.stderr.String())
	}
}

func TestFileOperationsAndRunShorthandRedaction(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX sh test")
	}

	h := newHarness(t)
	yamlPath := filepath.Join(h.dir, "secrets.yaml")
	envPath := filepath.Join(h.dir, ".env")

	// Set nested YAML key and flat .env key.
	if code := h.run("yaml_super_secret_111\n", "set", "-f", yamlPath, "db.password"); code != 0 {
		t.Fatalf("set yaml failed: %s", h.stderr.String())
	}
	if code := h.run("env_super_secret_222\n", "set", "-f", envPath, "API_KEY"); code != 0 {
		t.Fatalf("set env failed: %s", h.stderr.String())
	}

	// Get masked preview from YAML file.
	if code := h.run("", "get", "-f", yamlPath, "db.password"); code != 0 {
		t.Fatalf("get yaml failed: %s", h.stderr.String())
	}
	if strings.TrimSpace(h.stdout.String()) != secret.Mask("yaml_super_secret_111") {
		t.Fatalf("get yaml = %q", h.stdout.String())
	}

	// List shows `db.password -> DB_PASSWORD` only when key differs from env name, plus length.
	if code := h.run("", "list", "-f", envPath, "-f", yamlPath); code != 0 {
		t.Fatalf("list files failed: %s", h.stderr.String())
	}
	listOut := h.stdout.String()
	if !strings.Contains(listOut, "db.password -> DB_PASSWORD") {
		t.Fatalf("expected mapped nested key in list output:\n%s", listOut)
	}
	if strings.Contains(listOut, "API_KEY -> API_KEY") {
		t.Fatalf("flat key should not duplicate env name:\n%s", listOut)
	}
	if !strings.Contains(listOut, "21 chars") || !strings.Contains(listOut, "20 chars") {
		t.Fatalf("expected lengths in list output:\n%s", listOut)
	}

	// Run shorthand `lok -f ... -- <cmd>` injects env vars and redacts stdout with key name only.
	code := h.run("", "-f", envPath, "-f", yamlPath, "--",
		"sh", "-c", `printf 'db=%s api=%s\n' "$DB_PASSWORD" "$API_KEY"`)
	if code != 0 {
		t.Fatalf("run shorthand exit = %d, stderr = %s", code, h.stderr.String())
	}
	want := "db=[REDACTED:DB_PASSWORD] api=[REDACTED:API_KEY]\n"
	if h.stdout.String() != want {
		t.Fatalf("run stdout = %q, want %q", h.stdout.String(), want)
	}
	if strings.Contains(h.stdout.String(), "yaml_super_secret_111") || strings.Contains(h.stdout.String(), "env_super_secret_222") {
		t.Fatalf("run leaked raw secrets")
	}

	// Test lok init and auto-discovered lok.yaml merging file + keyring.
	if code := h.run("", "init"); code != 0 {
		t.Fatalf("init failed: %s", h.stderr.String())
	}
	if _, err := os.Stat(filepath.Join(h.dir, "lok.yaml")); err != nil {
		t.Fatalf("expected lok.yaml created by init: %v", err)
	}
	// Put a secret in the initialized project's keyring namespace.
	if code := h.run("keyring_super_secret_333\n", "set", "STRIPE_KEY"); code != 0 {
		t.Fatalf("set keyring failed: %s", h.stderr.String())
	}

	code = h.run("", "run", "--", "sh", "-c", `printf 'api=%s stripe=%s\n' "$API_KEY" "$STRIPE_KEY"`)
	if code != 0 {
		t.Fatalf("lok run with lok.yaml exit = %d, stderr = %s", code, h.stderr.String())
	}
	if h.stdout.String() != "api=[REDACTED:API_KEY] stripe=[REDACTED:STRIPE_KEY]\n" {
		t.Fatalf("lok run with lok.yaml stdout = %q", h.stdout.String())
	}
}

func TestRunRejectsNoRedactFlag(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX sh test")
	}
	h := newHarness(t)
	envPath := filepath.Join(h.dir, ".env")
	raw := "env_super_secret_no_redact"
	if code := h.run(raw+"\n", "set", "-f", envPath, "API_KEY"); code != 0 {
		t.Fatalf("set env failed: %s", h.stderr.String())
	}

	for _, args := range [][]string{
		{"run", "--no-redact", "-f", envPath, "--", "printenv", "API_KEY"},
		{"--no-redact", "-f", envPath, "--", "printenv", "API_KEY"},
	} {
		if code := h.run("", args...); code == 0 {
			t.Fatalf("%v: expected --no-redact to be rejected", args)
		}
		if strings.Contains(h.stdout.String()+h.stderr.String(), raw) {
			t.Fatalf("%v: leaked raw secret", args)
		}
	}
}

func TestDiscoveredConfigWritableByOthersIsRejected(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permissions")
	}
	h := newHarness(t)
	cfg := filepath.Join(h.dir, "lok.yaml")
	if err := os.WriteFile(cfg, []byte("keyring: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(cfg, 0o666); err != nil {
		t.Fatal(err)
	}
	if code := h.run("", "list"); code == 0 {
		t.Fatalf("expected list to refuse a world-writable discovered lok.yaml")
	}
	if !strings.Contains(h.stderr.String(), "writable by group or others") {
		t.Fatalf("stderr = %q", h.stderr.String())
	}
}

func TestInitReportsWorkingDirectoryErrorReadably(t *testing.T) {
	h := newHarness(t)
	h.app.Getwd = func() (string, error) { return "", os.ErrPermission }
	if code := h.run("", "init"); code == 0 {
		t.Fatalf("expected init to fail when cwd is unavailable")
	}
	if strings.Contains(h.stderr.String(), "%!") || !strings.Contains(h.stderr.String(), "permission denied") {
		t.Fatalf("stderr = %q", h.stderr.String())
	}
}

func TestRevealRequiresOSDialogApproval(t *testing.T) {
	h := newHarness(t)
	raw := "sk_live_super_secret_token_98765"
	if code := h.run(raw+"\n", "set", "API_KEY"); code != 0 {
		t.Fatalf("set failed: %s", h.stderr.String())
	}
	h.isTTY = true

	h.presence = func(string, string) error { return reveal.ErrAborted }
	h.randBuf = []byte{0xde, 0xad}
	if code := h.run("y\nAPI_KEY DEAD\n", "get", "--reveal", "API_KEY"); code == 0 {
		t.Fatalf("expected reveal to fail when the OS dialog is declined")
	}
	if strings.Contains(h.stdout.String()+h.stderr.String(), raw) {
		t.Fatalf("declined reveal leaked secret")
	}

	h.presence = nil
	if code := h.run("y\nAPI_KEY DEAD\n", "get", "--reveal", "API_KEY"); code == 0 {
		t.Fatalf("expected reveal to fail closed without a presence check")
	}
	if strings.Contains(h.stdout.String(), raw) {
		t.Fatalf("reveal without presence check leaked secret")
	}
}

func TestHelpStatesDevelopmentOnlyUse(t *testing.T) {
	h := newHarness(t)
	if code := h.run("", "help"); code != 0 {
		t.Fatalf("help exit = %d", code)
	}
	out := h.stdout.String()
	for _, want := range []string{"development", "not for staging or production"} {
		if !strings.Contains(out, want) {
			t.Fatalf("help output missing %q:\n%s", want, out)
		}
	}
}
