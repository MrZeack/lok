package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"testing/iotest"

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
	allowList := filepath.Join(t.TempDir(), "allowed.json")
	h.app.AllowListPath = func() (string, error) { return allowList, nil }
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

func TestNewDefaultAppAndInitDefaults(t *testing.T) {
	def := cli.NewDefaultApp()
	if def.Stdin == nil || def.Stdout == nil || def.Stderr == nil || def.KeyringProvider == nil ||
		def.Getwd == nil || def.IsTTY == nil || def.ReadPassword == nil ||
		def.Environ == nil || def.LookupEnv == nil || def.ConfirmPresence == nil {
		t.Fatalf("NewDefaultApp left nil fields: %+v", def)
	}

	var out, errOut bytes.Buffer
	bare := &cli.App{Stdout: &out, Stderr: &errOut}
	// Empty args prints usage and returns 0 without touching stores.
	if code := bare.Run(context.Background(), nil); code != 0 {
		t.Fatalf("empty args exit = %d, stderr = %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "Usage:") {
		t.Fatalf("expected usage on empty args, got %q", out.String())
	}

	for _, args := range [][]string{{"version"}, {"-v"}, {"-h"}} {
		out.Reset()
		errOut.Reset()
		if code := bare.Run(context.Background(), args); code != 0 {
			t.Fatalf("%v exit = %d, stderr = %s", args, code, errOut.String())
		}
	}
}

func TestCLIErrorsAndArgValidation(t *testing.T) {
	h := newHarness(t)

	// Unknown command returns exit 2.
	if code := h.run("", "unknown-cmd"); code != 2 {
		t.Fatalf("unknown command exit = %d, want 2", code)
	}

	// Bad flags return exit 2 across subcommands.
	for _, args := range [][]string{
		{"run", "--bogus-flag", "--", "echo", "hi"},
		{"set", "--bogus-flag", "K"},
		{"gen", "--bogus-flag", "K"},
		{"get", "--bogus-flag", "K"},
		{"list", "--bogus-flag"},
		{"rm", "--bogus-flag", "K"},
		{"init", "--bogus-flag"},
	} {
		if code := h.run("", args...); code != 2 {
			t.Fatalf("%v exit = %d, want 2", args, code)
		}
	}

	// Missing / extra positional args and invalid keys/formats return exit 1.
	for _, args := range [][]string{
		{"run"},
		{"set"},
		{"set", "bad..key"},
		{"set", "--format", "toml", "-f", filepath.Join(h.dir, "x.toml"), "K"},
		{"gen"},
		{"gen", "a", "b"},
		{"gen", "bad..key"},
		{"gen", "--type", "invalid", "K"},
		{"gen", "--length", "2", "K"},
		{"gen", "--format", "toml", "-f", filepath.Join(h.dir, "x.toml"), "K"},
		{"get"},
		{"get", "a", "b"},
		{"get", "bad..key"},
		{"get", "-f", filepath.Join(h.dir, "missing.env"), "K"},
		{"list", "extra-arg"},
		{"rm"},
		{"rm", "a", "b"},
		{"rm", "bad..key"},
		{"rm", "-f", filepath.Join(h.dir, "missing.env"), "K"},
	} {
		if code := h.run("secret_value_123456\n", args...); code != 1 {
			t.Fatalf("%v exit = %d, want 1 (stderr=%s)", args, code, h.stderr.String())
		}
	}
}

func TestSetTTYPromptRawAllowEmptyAndReorderedFlags(t *testing.T) {
	h := newHarness(t)
	envPath := filepath.Join(h.dir, ".env")

	// Interactive TTY ReadPassword success.
	h.isTTY = true
	h.passIn = "tty_secret_value_123456"
	if code := h.run("", "set", "TTY_KEY", "-f", envPath); code != 0 {
		t.Fatalf("TTY set failed: code=%d stderr=%s", code, h.stderr.String())
	}
	if !strings.Contains(h.stderr.String(), "Enter secret for TTY_KEY:") {
		t.Fatalf("expected TTY prompt in stderr: %q", h.stderr.String())
	}

	// Interactive TTY ReadPassword error.
	h.app.ReadPassword = func() ([]byte, error) { return nil, errors.New("tty read failed") }
	if code := h.run("", "set", "-f", envPath, "TTY_FAIL"); code != 1 {
		t.Fatalf("expected error on ReadPassword failure, got %d", code)
	}

	// Non-TTY stdin read error.
	h.isTTY = false
	h.stdout.Reset()
	h.stderr.Reset()
	h.app.Stdin = iotest.ErrReader(errors.New("pipe broken"))
	if code := h.app.Run(context.Background(), []string{"set", "-f", envPath, "ERR_KEY"}); code != 1 {
		t.Fatalf("expected error on stdin read failure, got %d", code)
	}

	// Empty secret rejected without --allow-empty, accepted with --allow-empty.
	if code := h.run("\n", "set", "-f", envPath, "EMPTY_KEY"); code != 1 {
		t.Fatalf("expected empty value rejection, got %d", code)
	}
	if code := h.run("\n", "set", "--allow-empty", "-f", envPath, "EMPTY_KEY"); code != 0 {
		t.Fatalf("expected --allow-empty to succeed: %s", h.stderr.String())
	}

	// --raw preserves trailing newline, and flags after positional args work (including --flag=val).
	rawPath := filepath.Join(h.dir, "custom.secrets")
	if code := h.run("line_with_nl\n", "set", "RAW_KEY", "--raw", "--format=env", "-f", rawPath); code != 0 {
		t.Fatalf("set --raw failed: %s", h.stderr.String())
	}
	if code := h.run("", "get", "-f", rawPath, "--format=env", "--reveal", "RAW_KEY"); code == 0 {
		t.Fatalf("expected non-TTY reveal to fail")
	}
	// Confirm via list that RAW_KEY length includes the preserved newline (13 chars).
	if code := h.run("", "list", "--format=env", "-f", rawPath); code != 0 {
		t.Fatalf("list custom format failed: %s", h.stderr.String())
	}
	if !strings.Contains(h.stdout.String(), "13 chars") {
		t.Fatalf("expected --raw newline length 13 chars, got:\n%s", h.stdout.String())
	}
}

func TestListEmptySingularAndSourcePrecedenceFlags(t *testing.T) {
	h := newHarness(t)

	// Empty list outputs "(no secrets found)" in text and "[]" in JSON.
	if code := h.run("", "list"); code != 0 {
		t.Fatalf("empty list failed: %s", h.stderr.String())
	}
	if strings.TrimSpace(h.stdout.String()) != "(no secrets found)" {
		t.Fatalf("empty list stdout = %q", h.stdout.String())
	}
	if code := h.run("", "list", "--json"); code != 0 {
		t.Fatalf("empty list --json failed: %s", h.stderr.String())
	}
	if strings.TrimSpace(h.stdout.String()) != "[]" {
		t.Fatalf("empty list --json = %q, want []", h.stdout.String())
	}

	// 1-char value formats as "1 char" (singular).
	envPath := filepath.Join(h.dir, ".env")
	if code := h.run("x\n", "set", "-f", envPath, "ONE_CHAR"); code != 0 {
		t.Fatalf("set 1-char failed: %s", h.stderr.String())
	}
	if code := h.run("", "list", "-f", envPath); code != 0 {
		t.Fatalf("list 1-char failed: %s", h.stderr.String())
	}
	if !strings.Contains(h.stdout.String(), "1 char ") && !strings.Contains(h.stdout.String(), "1 char\t") {
		// tabwriter turns tabs into spaces so check "1 char" without "1 chars".
		if !strings.Contains(h.stdout.String(), "1 char") || strings.Contains(h.stdout.String(), "1 chars") {
			t.Fatalf("expected singular '1 char', got:\n%s", h.stdout.String())
		}
	}

	// Project config with custom namespace and file source.
	otherEnv := filepath.Join(h.dir, "other.env")
	if code := h.run("other_secret_val\n", "set", "-f", otherEnv, "OTHER_KEY"); code != 0 {
		t.Fatalf("set otherEnv failed: %s", h.stderr.String())
	}
	if code := h.run("proj_keyring_secret\n", "set", "-n", "proj-ns", "KR_KEY"); code != 0 {
		t.Fatalf("set proj-ns failed: %s", h.stderr.String())
	}
	if code := h.run("override_keyring_secret\n", "set", "-n", "custom-ns", "OVR_KEY"); code != 0 {
		t.Fatalf("set custom-ns failed: %s", h.stderr.String())
	}
	cfgPath := filepath.Join(h.dir, "custom-lok.yaml")
	if err := os.WriteFile(cfgPath, []byte("namespace: proj-ns\nkeyring: true\nfiles:\n  - .env\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// -c <path> combined with -f <otherEnv> includes config files, -f files, and keyring.
	if code := h.run("", "list", "-c", cfgPath, "-f", otherEnv); code != 0 {
		t.Fatalf("list -c -f failed: %s", h.stderr.String())
	}
	for _, want := range []string{"ONE_CHAR", "OTHER_KEY", "KR_KEY"} {
		if !strings.Contains(h.stdout.String(), want) {
			t.Fatalf("list -c -f missing %q:\n%s", want, h.stdout.String())
		}
	}

	// --no-keyring hides keyring entries.
	if code := h.run("", "list", "-c", cfgPath, "--no-keyring"); code != 0 {
		t.Fatalf("list --no-keyring failed: %s", h.stderr.String())
	}
	if strings.Contains(h.stdout.String(), "KR_KEY") || !strings.Contains(h.stdout.String(), "ONE_CHAR") {
		t.Fatalf("unexpected --no-keyring output:\n%s", h.stdout.String())
	}

	// --keyring combined with -f includes default keyring alongside -f (when no lok.yaml auto-discovered).
	if code := h.run("def_kr_secret_value\n", "set", "DEF_KR"); code != 0 {
		t.Fatalf("set default keyring failed: %s", h.stderr.String())
	}
	if code := h.run("", "list", "--no-config", "-f", otherEnv, "--keyring"); code != 0 {
		t.Fatalf("list -f --keyring failed: %s", h.stderr.String())
	}
	if !strings.Contains(h.stdout.String(), "OTHER_KEY") || !strings.Contains(h.stdout.String(), "DEF_KR") {
		t.Fatalf("expected both -f and default keyring:\n%s", h.stdout.String())
	}

	// -n overrides config namespace.
	if code := h.run("", "list", "-c", cfgPath, "-n", "custom-ns"); code != 0 {
		t.Fatalf("list -n failed: %s", h.stderr.String())
	}
	if !strings.Contains(h.stdout.String(), "OVR_KEY") || strings.Contains(h.stdout.String(), "KR_KEY") {
		t.Fatalf("expected custom-ns override:\n%s", h.stdout.String())
	}

	// Missing -c config path fails cleanly.
	if code := h.run("", "list", "-c", filepath.Join(h.dir, "nope.yaml")); code == 0 {
		t.Fatalf("expected error for missing -c config")
	}
}

func TestGetConfigFallbackAndRmFile(t *testing.T) {
	h := newHarness(t)
	envPath := filepath.Join(h.dir, ".env")
	if code := h.run("fallback_file_secret_99\n", "set", "-f", envPath, "FILE_ONLY"); code != 0 {
		t.Fatalf("set failed: %s", h.stderr.String())
	}
	cfgPath := filepath.Join(h.dir, "lok.yaml")
	if err := os.WriteFile(cfgPath, []byte("namespace: get-test\nkeyring: true\nfiles:\n  - .env\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	h.isTTY = true
	if code := h.run("y\n", "allow"); code != 0 {
		t.Fatalf("allow failed: %s", h.stderr.String())
	}
	h.isTTY = false

	// `lok get` falls back from keyring to lok.yaml file source.
	if code := h.run("", "get", "FILE_ONLY"); code != 0 {
		t.Fatalf("get fallback failed: %s", h.stderr.String())
	}
	if strings.TrimSpace(h.stdout.String()) != secret.Mask("fallback_file_secret_99") {
		t.Fatalf("get fallback = %q", h.stdout.String())
	}

	// Missing key returns clear error.
	if code := h.run("", "get", "DOES_NOT_EXIST"); code == 0 || !strings.Contains(h.stderr.String(), "not found") {
		t.Fatalf("expected not found error, code=%d stderr=%q", code, h.stderr.String())
	}

	// `lok rm -f` deletes from file and second delete fails.
	if code := h.run("", "rm", "-f", envPath, "FILE_ONLY"); code != 0 {
		t.Fatalf("rm -f failed: %s", h.stderr.String())
	}
	if code := h.run("", "rm", "-f", envPath, "FILE_ONLY"); code == 0 {
		t.Fatalf("expected second rm -f to fail")
	}
}

func TestInitOptionsAndNamespaceSanitization(t *testing.T) {
	// Subdir without .env writes commented # files: and sanitizes special chars / ".." / >64 chars.
	// Windows strips trailing spaces from directory names, so the name must not end in one.
	longBad := strings.TrimSpace(strings.Repeat("A..B ", 20))
	baseDir := t.TempDir()
	workDir := filepath.Join(baseDir, longBad)
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	h := newHarness(t)
	h.dir = workDir

	if code := h.run("", "init"); code != 0 {
		t.Fatalf("init failed: %s", h.stderr.String())
	}
	rawCfg, err := os.ReadFile(filepath.Join(workDir, "lok.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rawCfg), "# files:") {
		t.Fatalf("expected commented files section when .env absent:\n%s", string(rawCfg))
	}

	// Refuses overwrite without --force.
	if code := h.run("", "init"); code == 0 {
		t.Fatalf("expected error overwriting lok.yaml without --force")
	}
	// Invalid -n fails validation.
	if code := h.run("", "init", "--force", "-n", "bad/ns"); code == 0 {
		t.Fatalf("expected error for invalid -n in init")
	}
	// Succeeds with --force and explicit -n.
	if code := h.run("", "init", "--force", "-n", "custom-proj"); code != 0 {
		t.Fatalf("init --force -n failed: %s", h.stderr.String())
	}
	rawCfg, err = os.ReadFile(filepath.Join(workDir, "lok.yaml"))
	if err != nil || !strings.Contains(string(rawCfg), "namespace: custom-proj") {
		t.Fatalf("expected custom-proj namespace in lok.yaml, got %q (%v)", string(rawCfg), err)
	}

	// All-invalid directory name falls back to "default".
	symDir := filepath.Join(baseDir, "___")
	if err := os.MkdirAll(symDir, 0o755); err != nil {
		t.Fatal(err)
	}
	h.dir = symDir
	if code := h.run("", "init"); code != 0 {
		t.Fatalf("init on symbol dir failed: %s", h.stderr.String())
	}
	rawSym, err := os.ReadFile(filepath.Join(symDir, "lok.yaml"))
	if err != nil || !strings.Contains(string(rawSym), "namespace: default") {
		t.Fatalf("expected default fallback namespace, got %q (%v)", string(rawSym), err)
	}
}

func TestRunWithoutDoubleDashAndErrors(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX sh test")
	}
	h := newHarness(t)
	envPath := filepath.Join(h.dir, ".env")
	if code := h.run("secret_value_abc12345\n", "set", "-f", envPath, "MY_SECRET"); code != 0 {
		t.Fatalf("set failed: %s", h.stderr.String())
	}

	// `lok run` without `--` runs positional command via fs.Args().
	if code := h.run("", "run", "-f", envPath, "sh", "-c", `printf '%s\n' "$MY_SECRET"`); code != 0 {
		t.Fatalf("run without -- failed: code=%d stderr=%s", code, h.stderr.String())
	}
	if h.stdout.String() != "[REDACTED:MY_SECRET]\n" {
		t.Fatalf("stdout = %q", h.stdout.String())
	}

	// Nonexistent command returns exit 1 and readable error.
	if code := h.run("", "--", "/nonexistent/binary-for-lok-test"); code != 1 {
		t.Fatalf("nonexistent cmd exit = %d, want 1", code)
	}

	// Dangerous env var (PATH) is refused by run.
	if code := h.run("/tmp/evil\n", "set", "-f", envPath, "PATH"); code != 0 {
		t.Fatalf("set PATH failed: %s", h.stderr.String())
	}
	if code := h.run("", "-f", envPath, "--", "sh", "-c", "echo ok"); code != 1 || !strings.Contains(h.stderr.String(), "refusing to inject") {
		t.Fatalf("expected run to refuse PATH secret, code=%d stderr=%q", code, h.stderr.String())
	}
}

func TestInitNeverWritesThroughSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges on Windows")
	}
	outside := t.TempDir()
	for _, force := range []bool{false, true} {
		h := newHarness(t)
		dangling := filepath.Join(outside, fmt.Sprintf("planted-%v.yaml", force))
		existing := filepath.Join(outside, fmt.Sprintf("existing-%v.yaml", force))
		if err := os.WriteFile(existing, []byte("keep\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, target := range []string{dangling, existing} {
			link := filepath.Join(h.dir, "lok.yaml")
			_ = os.Remove(link)
			if err := os.Symlink(target, link); err != nil {
				t.Fatal(err)
			}
			args := []string{"init"}
			if force {
				args = append(args, "--force")
			}
			if code := h.run("", args...); code == 0 {
				t.Fatalf("init %v through symlink to %s succeeded", args, target)
			}
		}
		if _, err := os.Stat(dangling); !os.IsNotExist(err) {
			t.Fatalf("init created a file outside the project through a symlink (force=%v)", force)
		}
		if data, _ := os.ReadFile(existing); string(data) != "keep\n" {
			t.Fatalf("init overwrote a file outside the project (force=%v): %q", force, data)
		}
	}
}

func TestDiscoveredConfigRequiresExplicitApproval(t *testing.T) {
	h := newHarness(t)
	if err := os.MkdirAll(filepath.Join(h.dir, "config"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(h.dir, "config", "dev.env"), []byte("REPO_TOKEN=repo_value_123456\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(h.dir, "lok.yaml")
	if err := os.WriteFile(cfg, []byte("keyring: false\nfiles:\n  - config/dev.env\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if code := h.run("", "list"); code == 0 {
		t.Fatalf("list used an unapproved lok.yaml")
	}
	if msg := h.stderr.String(); !strings.Contains(msg, "not approved") || !strings.Contains(msg, "lok allow") {
		t.Fatalf("stderr should explain how to approve: %q", msg)
	}
	if code := h.run("", "-f", filepath.Join(h.dir, "config", "dev.env"), "--", "true"); code == 0 {
		t.Fatalf("run used an unapproved lok.yaml")
	}

	// Approval needs a human at a terminal.
	if code := h.run("y\n", "allow"); code == 0 {
		t.Fatalf("allow succeeded without a TTY")
	}
	h.isTTY = true
	if code := h.run("n\n", "allow"); code == 0 {
		t.Fatalf("allow succeeded after answering no")
	}
	if code := h.run("y\n", "allow"); code != 0 {
		t.Fatalf("allow failed: %s", h.stderr.String())
	}
	if prompt := h.stderr.String(); !strings.Contains(prompt, fmt.Sprintf("%q", filepath.Join(h.dir, "config", "dev.env"))) || !strings.Contains(prompt, "keyring: false") {
		t.Fatalf("allow should show what it approves: %q", prompt)
	}
	h.isTTY = false

	if code := h.run("", "list"); code != 0 || !strings.Contains(h.stdout.String(), "REPO_TOKEN") {
		t.Fatalf("list after approval: code=%d stdout=%q stderr=%q", code, h.stdout.String(), h.stderr.String())
	}

	// Any change to the file needs a new approval.
	if err := os.WriteFile(cfg, []byte("keyring: false\nfiles:\n  - config/dev.env\n  - ../other.env\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := h.run("", "list"); code == 0 || !strings.Contains(h.stderr.String(), "not approved") {
		t.Fatalf("modified lok.yaml was still trusted: code=%d stderr=%q", code, h.stderr.String())
	}

	// Explicit choices bypass discovery.
	if code := h.run("", "list", "--no-config", "--no-keyring"); code != 0 {
		t.Fatalf("--no-config: %s", h.stderr.String())
	}
	if code := h.run("", "list", "-c", cfg); code == 0 {
		t.Fatalf("expected -c with a missing optional file to fail on ../other.env, got success")
	}
	if strings.Contains(h.stderr.String(), "not approved") {
		t.Fatalf("-c must not require approval: %q", h.stderr.String())
	}

	// Revocation.
	h.isTTY = true
	if code := h.run("y\n", "allow"); code != 0 {
		t.Fatalf("re-allow failed: %s", h.stderr.String())
	}
	h.isTTY = false
	if code := h.run("", "allow", "--revoke"); code != 0 {
		t.Fatalf("revoke failed: %s", h.stderr.String())
	}
	if code := h.run("", "list"); code == 0 {
		t.Fatalf("revoked lok.yaml still trusted")
	}
}
