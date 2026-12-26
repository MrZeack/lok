package main_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/MrZeack/lok/internal/secret"
)

func buildBinary(t *testing.T) string {
	t.Helper()
	name := "lok"
	if runtime.GOOS == "windows" {
		name = "lok.exe"
	}
	bin := filepath.Join(t.TempDir(), name)
	cmd := exec.Command("go", "build", "-o", bin, ".")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build failed: %v\n%s", err, string(out))
	}
	return bin
}

func runLok(bin, dir, stdin string, args ...string) (stdout, stderr string, exitCode int) {
	cmd := exec.Command(bin, args...)
	cmd.Dir = dir
	cmd.Stdin = strings.NewReader(stdin)
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err := cmd.Run()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return outBuf.String(), errBuf.String(), ee.ExitCode()
		}
		return outBuf.String(), errBuf.String(), -1
	}
	return outBuf.String(), errBuf.String(), 0
}

func TestBinaryVersionMatchesManifest(t *testing.T) {
	bin := buildBinary(t)
	rawVer, err := os.ReadFile(filepath.Join("..", "..", "VERSION"))
	if err != nil {
		t.Fatalf("read VERSION: %v", err)
	}
	wantVer := strings.TrimSpace(string(rawVer))

	stdout, stderr, code := runLok(bin, t.TempDir(), "", "--version")
	if code != 0 {
		t.Fatalf("--version exit=%d stderr=%s", code, stderr)
	}
	if strings.TrimSpace(stdout) != "lok "+wantVer {
		t.Fatalf("--version = %q, want %q", strings.TrimSpace(stdout), "lok "+wantVer)
	}
}

func TestBinaryEndToEndAcrossConfigFormats(t *testing.T) {
	bin := buildBinary(t)
	dir := t.TempDir()

	envFile := filepath.Join(dir, ".env")
	jsonFile := filepath.Join(dir, "secrets.json")
	yamlFile := filepath.Join(dir, "secrets.yaml")
	iniFile := filepath.Join(dir, "secrets.ini")

	envSecret := "sk_env_binary_secret_1111"
	jsonSecret := "sk_json_binary_secret_2222"
	yamlSecret := "sk_yaml_binary_secret_3333"
	iniSecret := "sk_ini_binary_secret_4444"

	// Store secrets via stdin across all 4 file formats.
	for _, tc := range []struct {
		file, key, val string
	}{
		{envFile, "API_KEY", envSecret},
		{jsonFile, "db.password", jsonSecret},
		{yamlFile, "stripe.token", yamlSecret},
		{iniFile, "redis.password", iniSecret},
	} {
		out, errOut, code := runLok(bin, dir, tc.val+"\n", "set", "-f", tc.file, tc.key)
		if code != 0 {
			t.Fatalf("set %s in %s failed: code=%d stderr=%s", tc.key, tc.file, code, errOut)
		}
		if strings.Contains(out+errOut, tc.val) {
			t.Fatalf("set leaked raw secret %s", tc.key)
		}
	}

	// Generate a random secret in .env without printing it.
	out, errOut, code := runLok(bin, dir, "", "gen", "-f", envFile, "--type", "hex", "--length", "32", "JWT_SECRET")
	if code != 0 {
		t.Fatalf("gen failed: code=%d stderr=%s", code, errOut)
	}
	if !strings.Contains(out, "****") {
		t.Fatalf("gen should print masked preview, got %q", out)
	}

	// Default get returns masked preview only.
	out, errOut, code = runLok(bin, dir, "", "get", "-f", jsonFile, "db.password")
	if code != 0 {
		t.Fatalf("get failed: code=%d stderr=%s", code, errOut)
	}
	if strings.TrimSpace(out) != secret.Mask(jsonSecret) {
		t.Fatalf("get = %q, want %q", strings.TrimSpace(out), secret.Mask(jsonSecret))
	}

	// Non-TTY reveal MUST be rejected even with piped confirmation text.
	out, errOut, code = runLok(bin, dir, "y\ndb.password 0000\n", "get", "--reveal", "-f", jsonFile, "db.password")
	if code == 0 {
		t.Fatalf("expected non-TTY reveal to fail")
	}
	if strings.Contains(out+errOut, jsonSecret) {
		t.Fatalf("non-TTY reveal leaked secret")
	}

	// List table shows compact KEY, LENGTH, SOURCE without redundant ENV/BACKEND columns.
	out, errOut, code = runLok(bin, dir, "", "list", "-f", envFile, "-f", jsonFile)
	if code != 0 {
		t.Fatalf("list table failed: code=%d stderr=%s", code, errOut)
	}
	if strings.Contains(out, envSecret) || strings.Contains(out, jsonSecret) {
		t.Fatalf("list table leaked secret value")
	}
	if !strings.Contains(out, "KEY") || !strings.Contains(out, "LENGTH") || !strings.Contains(out, "SOURCE") || !strings.Contains(out, "db.password -> DB_PASSWORD") {
		t.Fatalf("unexpected list table:\n%s", out)
	}

	// List JSON returns all keys across all 4 files with zero secret values.
	out, errOut, code = runLok(bin, dir, "", "list", "--json", "-f", envFile, "-f", jsonFile, "-f", yamlFile, "-f", iniFile)
	if code != 0 {
		t.Fatalf("list failed: code=%d stderr=%s", code, errOut)
	}
	for _, raw := range []string{envSecret, jsonSecret, yamlSecret, iniSecret} {
		if strings.Contains(out, raw) {
			t.Fatalf("list --json leaked secret %q", raw)
		}
	}
	var entries []secret.Entry
	if err := json.Unmarshal([]byte(out), &entries); err != nil {
		t.Fatalf("invalid list JSON: %v", err)
	}
	if len(entries) != 5 {
		t.Fatalf("len(entries) = %d, want 5 (%+v)", len(entries), entries)
	}

	// Inject all 4 files via `lok -f ... -- <cmd>` and verify redaction + exit code.
	if runtime.GOOS != "windows" {
		out, errOut, code = runLok(bin, dir, "",
			"-f", envFile, "-f", jsonFile, "-f", yamlFile, "-f", iniFile,
			"--", "sh", "-c",
			`printf '%s|%s|%s|%s\n' "$API_KEY" "$DB_PASSWORD" "$STRIPE_TOKEN" "$REDIS_PASSWORD"; printf 'err:%s\n' "$API_KEY" >&2; exit 3`)
		if code != 3 {
			t.Fatalf("expected child exit code 3, got %d (stderr=%s)", code, errOut)
		}
		wantOut := "[REDACTED:API_KEY]|[REDACTED:DB_PASSWORD]|[REDACTED:STRIPE_TOKEN]|[REDACTED:REDIS_PASSWORD]\n"
		if out != wantOut {
			t.Fatalf("stdout = %q, want %q", out, wantOut)
		}
		if errOut != "err:[REDACTED:API_KEY]\n" {
			t.Fatalf("stderr = %q", errOut)
		}
	}
}
